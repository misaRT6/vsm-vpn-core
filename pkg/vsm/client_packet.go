package vsm

// Client-side packet-up transport (xhttpMode "packet-up").
//
// Один packet-up "туннель" = одна пара (серия uplink-POST, серия downlink-GET)
// с общим 128-bit sid. Виртуальный дуплексный net.Conn (packetClientConn) склеивает:
//
//	Запись (клиент -> сервер): чанки 32–256 КБ шифруются AEAD с seq, отправляются
//	параллельными независимыми POST (in-flight окно, ретраи) с query-параметром a={ack}.
//	Чтение (сервер -> клиент): длинные GET /{sid}.ts?o={offset}&k={token}; при обрыве
//	(Cloudflare 75–90 c, смена сети Wi-Fi ↔ 4G) GET молча переоткрывается с offset —
//	yamux.Session живёт на виртуальном конне и ничего не замечает.
//
// Handshake: seq=0 POST несёт стандартный BuildClientHandshake-пакет.

import (
	"context"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"vsm-core/pkg/camouflage"
	"vsm-core/pkg/proto"
)

const (
	// packetInFlightWindow — максимум одновременных uplink-POST на один туннель.
	packetInFlightWindow = 8

	// packetPOSTRetry — число попыток одного POST (с паузой 300 мс между ними).
	packetPOSTRetry = 30

	// packetGETRetry — пауза между попытками переоткрытия downlink-GET.
	packetGETRetryPause = 400 * time.Millisecond

	// packetClientStallTimeout — таймаут застрявшего пакета в клиентском reorder.
	packetClientStallTimeout = 8 * time.Second

	// packetHandshakeAckTimeout — сколько ждём ответ на handshake-POST.
	packetHandshakeTimeout = 20 * time.Second
)

// packetClientConn — виртуальный дуплексный net.Conn клиента packet-up.
type packetClientConn struct {
	sid    [proto.PacketSIDLen]byte
	sidHex string
	sess   *camouflage.SessionContext
	tr     packetTransport
	keys   *proto.SessionKeys
	runCtx context.Context

	tunnelRef *packetTunnel // для чистого закрытия GET-цикла

	// downlink reorder: GET-и могут пересекаться (старый GET ещё отдаёт хвост),
	// но кадры строго нумерованы сервером — клиент собирает их по seq.
	downReorder *proto.ReorderBuffer
	downOut     <-chan []byte

	rotMin time.Duration // минимальный интервал ротации downlink-GET
	rotMax time.Duration // максимальный интервал ротации downlink-GET

	curCancelMu sync.Mutex
	curCancel   context.CancelFunc // отмена текущего GET (forceCutDownlink)

	readMu     sync.Mutex
	readRemain []byte

	upQueue     chan []byte // исходящие чанки (упорядоченные seq)
	upSeq       atomic.Uint64
	lastDataSeq atomic.Uint64 // последний успешно отправленный data-seq (для ack-only POST)
	lastAckSent atomic.Uint64 // последний ack, отправленный ack-ticker-ом (дедупликация)
	pendMu      sync.Mutex
	pending     []byte // накопитель мелких записей до минимального чанка

	ackCounter atomic.Uint64 // последний полученный downlink-кадр (для ?a=)
	closed     atomic.Bool
	closeCh    chan struct{}
	closeOne   sync.Once
}

// packetTunnel агрегирует ресурсы одного packet-up туннеля для чистого закрытия.
type packetTunnel struct {
	conn      *packetClientConn
	getCancel context.CancelFunc
}

// packetTransport — минимальный интерфейс транспорта packet-up (инъекция для тестов:
// BrowserEngine в продакшене, обычный http.Client поверх httptest в тестах).
type packetTransport interface {
	PacketPOST(ctx context.Context, sess *camouflage.SessionContext, sidHex string, seq uint64, ack uint64, wire []byte) error
	PacketGET(ctx context.Context, sess *camouflage.SessionContext, sidHex string, offset uint64, token string) (*http.Response, error)
}

// newPacketClientConn конструирует клиентский виртуальный конн packet-up.
// rotMin/rotMax — границы случайного интервала ротации downlink-GET (анти-DPI:
// клиент сам закрывает GET до таймаутов CDN; 0 = 45–55 c по умолчанию).
func newPacketClientConn(tr packetTransport, sess *camouflage.SessionContext, keys *proto.SessionKeys, sid [proto.PacketSIDLen]byte, runCtx context.Context, rotMin, rotMax time.Duration) *packetClientConn {
	sidHex := hex.EncodeToString(sid[:])
	if rotMin <= 0 {
		rotMin, rotMax = 45*time.Second, 55*time.Second
	}
	cc := &packetClientConn{
		sid:         sid,
		sidHex:      sidHex,
		sess:        sess,
		tr:          tr,
		keys:        keys,
		runCtx:      runCtx,
		rotMin:      rotMin,
		rotMax:      rotMax,
		downReorder: proto.NewReorderBuffer(0, proto.MaxReorderWindow, packetClientStallTimeout, 512),
		upQueue:     make(chan []byte, 64),
		closeCh:     make(chan struct{}),
	}
	cc.downOut = cc.downReorder.Out()
	return cc
}

// packetDownlinkRotation — интервал ротации downlink-GET под конфиг CDN:
// случайный в [45, PacketDownlinkMaxSec] сек (по умолчанию 45–55 под 60s
// origin timeout Яндекс CDN / CDNvideo / cdnnow!, до 90 под Cloudflare).
func (c *Client) packetDownlinkRotation() (min, max time.Duration) {
	maxSec := int64(c.cfg.Camouflage.PacketDownlinkMaxSec)
	if maxSec <= 0 {
		maxSec = 55
	}
	if maxSec > 90 {
		maxSec = 90
	}
	minSec := int64(45)
	if maxSec < minSec {
		minSec = maxSec
	}
	return time.Duration(minSec) * time.Second, time.Duration(maxSec) * time.Second
}

// dialPacketUpTunnel выполняет handshake (seq=0 POST) и возвращает слот yamux-пула.
func (c *Client) dialPacketUpTunnel(ctx context.Context, visit *camouflage.SessionContext) (*poolSlot, error) {
	pkt, c2sKey, s2cKey, _, _, err := c.buildHandshake(visit.CurrentServerTimeMs())
	if err != nil {
		return nil, err
	}

	keys, err := proto.NewSessionKeysFromRaw(c2sKey, s2cKey)
	if err != nil {
		return nil, err
	}
	// Клиент v3: включает эпохи ratchet-а packet-up (эпоха в nonce, совместимо
	// по проводному формату со старыми серверами — они читают эпоху 0).
	keys.V3 = true

	sid := proto.NewPacketSID()
	sidHex := hex.EncodeToString(sid[:])

	runCtx := c.runCtx
	if runCtx == nil {
		runCtx = context.Background()
	}

	rotMin, rotMax := c.packetDownlinkRotation()
	cc := newPacketClientConn(c.browser, visit, keys, sid, runCtx, rotMin, rotMax)

	// Handshake: seq=0 POST несёт сырой BuildClientHandshake-пакет (как в stream-one):
	// сервер прогоняет его через VerifyClientHandshake + NonceCache напрямую.
	hsCtx, hsCancel := context.WithTimeout(ctx, packetHandshakeTimeout)
	defer hsCancel()
	if err := c.browser.PacketPOST(hsCtx, visit, sidHex, 0, 0, pkt); err != nil {
		return nil, fmt.Errorf("packet-up handshake failed: %w", err)
	}

	tunnel := &packetTunnel{conn: cc}
	cc.tunnelRef = tunnel

	// Downlink-цикл: бесконечные GET с resumption по offset (Zero-Drop).
	getCtx, getCancel := context.WithCancel(runCtx)
	tunnel.getCancel = getCancel
	go cc.runDownlinkLoop(getCtx)

	// Uplink-воркер: параллельные POST из очереди чанков.
	go cc.runUplinkLoop()

	// Ack-тикер: подтверждающие POST при простое uplink-данных — иначе
	// кольцевой буфер сервера заполняется и Write блокируется навсегда.
	go cc.runAckTicker()

	yamuxConn := &packetYamuxConn{client: cc}
	slot, err := c.wrapYamuxClient(yamuxConn)
	if err != nil {
		getCancel()
		return nil, err
	}
	// При закрытии yamux-сессии гасим оба цикла (poll IsClosed — у yamux нет Done()).
	go func() {
		for {
			select {
			case <-cc.closeCh:
				return
			case <-getCtx.Done():
				return
			case <-time.After(500 * time.Millisecond):
			}
			if slot.sess.IsClosed() {
				cc.Close()
				return
			}
		}
	}()
	return slot, nil
}

// packetYamuxConn адаптирует packetClientConn в net.Conn для yamux.Client.
type packetYamuxConn struct {
	client *packetClientConn
}

func (y *packetYamuxConn) Read(p []byte) (int, error)         { return y.client.Read(p) }
func (y *packetYamuxConn) Write(p []byte) (int, error)        { return y.client.Write(p) }
func (y *packetYamuxConn) Close() error                       { return y.client.Close() }
func (y *packetYamuxConn) LocalAddr() net.Addr                { return y.client.LocalAddr() }
func (y *packetYamuxConn) RemoteAddr() net.Addr               { return y.client.RemoteAddr() }
func (y *packetYamuxConn) SetDeadline(t time.Time) error      { return nil }
func (y *packetYamuxConn) SetReadDeadline(t time.Time) error  { return nil }
func (y *packetYamuxConn) SetWriteDeadline(t time.Time) error { return nil }

// packetClientAddr — минимальный net.Addr клиента packet-up.
type packetClientAddr string

func (a packetClientAddr) Network() string { return "vsm-packet" }
func (a packetClientAddr) String() string  { return string(a) }

func (cc *packetClientConn) LocalAddr() net.Addr  { return packetClientAddr("packet-up-client") }
func (cc *packetClientConn) RemoteAddr() net.Addr { return packetClientAddr(cc.sidHex[:12]) }

func (cc *packetClientConn) SetDeadline(t time.Time) error      { return nil }
func (cc *packetClientConn) SetReadDeadline(t time.Time) error  { return nil }
func (cc *packetClientConn) SetWriteDeadline(t time.Time) error { return nil }

// Close останавливает uplink/downlink циклы и reorder.
func (cc *packetClientConn) Close() error {
	cc.closeOne.Do(func() {
		cc.closed.Store(true)
		close(cc.closeCh)
		cc.downReorder.Close()
		if cc.tunnelRef != nil && cc.tunnelRef.getCancel != nil {
			cc.tunnelRef.getCancel()
		}
	})
	return nil
}

func (cc *packetClientConn) waitClosed() <-chan struct{} { return cc.closeCh }

// Write режет исходящий поток на чанки 32–256 КБ и ставит их в очередь uplink.
// Seq назначаются строго по порядку — порядок байт на выходе сервера гарантирован reorder.
// Мелкие записи (yamux-кадры < 32 КБ) накапливаются до минимального чанка,
// чтобы все uplink-POST проходили буферизирующие CDN в заданном диапазоне размеров.
func (cc *packetClientConn) Write(p []byte) (int, error) {
	total := 0
	for len(p) > 0 {
		if cc.closed.Load() {
			return total, io.ErrClosedPipe
		}
		cc.pendMu.Lock()
		space := proto.PacketMinChunkSize - len(cc.pending)
		take := len(p)
		if take > space {
			take = space
		}
		cc.pending = append(cc.pending, p[:take]...)
		p = p[take:]
		total += take
		var chunk []byte
		if len(cc.pending) >= proto.PacketMinChunkSize {
			chunk = cc.pending
			cc.pending = nil
		}
		cc.pendMu.Unlock()
		if chunk != nil {
			if err := cc.enqueueChunk(chunk); err != nil {
				return total, err
			}
		}
	}
	return total, nil
}

// flushPending досылает накопленный хвост (вызывается наблюдателем при простое очереди).
func (cc *packetClientConn) flushPending() {
	cc.pendMu.Lock()
	if len(cc.pending) == 0 {
		cc.pendMu.Unlock()
		return
	}
	chunk := cc.pending
	cc.pending = nil
	cc.pendMu.Unlock()
	_ = cc.enqueueChunk(chunk)
}

func (cc *packetClientConn) enqueueChunk(chunk []byte) error {
	select {
	case <-cc.closeCh:
		return io.ErrClosedPipe
	case cc.upQueue <- chunk:
		return nil
	}
}

// runUplinkLoop шлёт чанки параллельными независимыми POST с ретраями.
func (cc *packetClientConn) runUplinkLoop() {
	var wg sync.WaitGroup
	sem := make(chan struct{}, packetInFlightWindow)

	// Наблюдатель простоя: досылает накопленный хвост < 32 КБ каждые 10 мс,
	// сохраняя коалесинг мелких записей без 120-мс лага на интерактивных запросах.
	go func() {
		ticker := time.NewTicker(10 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-cc.closeCh:
				return
			case <-ticker.C:
				cc.flushPending()
			}
		}
	}()

	for {
		select {
		case <-cc.closeCh:
			// Чистое закрытие: сначала дренируем накопленную очередь — иначе
			// close-маркер получит seq ещё не отправленных чанков, сервер
			// поставит его в reorder как данные, и сессия не закроется никогда
			// (утечка). Только после реальной отправки всех чанков шлём маркер.
			for {
				cc.flushPending() // хвост < 32 КБ — в очередь (получит свой seq)
				select {
				case chunk := <-cc.upQueue:
					seq := cc.upSeq.Add(1)
					wg.Add(1)
					sem <- struct{}{}
					go func(seq uint64, chunk []byte) {
						defer wg.Done()
						defer func() { <-sem }()
						cc.sendChunkWithRetry(seq, chunk)
					}(seq, chunk)
					continue
				default:
				}
				break
			}
			wg.Wait()
			cc.sendCloseMarker()
			return
		case chunk, ok := <-cc.upQueue:
			if !ok {
				wg.Wait()
				return
			}
			seq := cc.upSeq.Add(1) // seq=0 занят handshake: данные идут с 1
			wg.Add(1)
			sem <- struct{}{}
			go func(seq uint64, chunk []byte) {
				defer wg.Done()
				defer func() { <-sem }()
				cc.sendChunkWithRetry(seq, chunk)
			}(seq, chunk)
		}
	}
}

// sendCloseMarker шлёт пустой uplink-пакет (data len = 0) — сигнал серверу закрыть сессию.
func (cc *packetClientConn) sendCloseMarker() {
	seq := cc.upSeq.Add(1)
	wire := cc.keys.SealUplink(seq, proto.EncodePacketMsg(proto.PacketMsgClose, nil))
	ctx, cancel := context.WithTimeout(cc.runCtx, 5*time.Second)
	defer cancel()
	_ = cc.tr.PacketPOST(ctx, cc.sess, cc.sidHex, seq, cc.ackCounter.Load(), wire)
}

// runAckTicker шлёт ack-only POST, когда downlink-кадры продвигаются, а данные
// uplink уже не идут: без этого кольцевой буфер сервера заполняется неоттверждёнными
// кадрами и Write блокируется навсегда (ack-путь должен жить независимо от данных).
// Ack-only POST = повтор последнего data-seq с пустым payload и свежим ?a=:
// сервер применяет Ack до reorder.Push, повтор отбрасывается как дубликат.
func (cc *packetClientConn) runAckTicker() {
	ticker := time.NewTicker(200 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-cc.closeCh:
			return
		case <-ticker.C:
		}
		ack := cc.ackCounter.Load()
		lastSeq := cc.lastDataSeq.Load()
		if ack == 0 || lastSeq == 0 || cc.lastAckSent.Swap(ack) == ack {
			continue
		}
		wire := cc.keys.SealUplink(lastSeq, proto.EncodePacketMsg(proto.PacketMsgData, nil))
		ctx, cancel := context.WithTimeout(cc.runCtx, 5*time.Second)
		_ = cc.tr.PacketPOST(ctx, cc.sess, cc.sidHex, lastSeq, ack, wire)
		cancel()
	}
}

// sendChunkWithRetry шлёт один чанк до успеха (независимый POST можно повторять
// сколько угодно — повторная доставка гасится reorder-ом сервера как дубликат).
func (cc *packetClientConn) sendChunkWithRetry(seq uint64, chunk []byte) {
	wire := cc.keys.SealUplink(seq, proto.EncodePacketMsg(proto.PacketMsgData, chunk))
	ack := cc.ackCounter.Load()

	for attempt := 0; attempt < packetPOSTRetry; attempt++ {
		if cc.closed.Load() {
			return
		}
		attemptCtx, cancel := context.WithTimeout(cc.runCtx, 30*time.Second)
		err := cc.tr.PacketPOST(attemptCtx, cc.sess, cc.sidHex, seq, ack, wire)
		cancel()
		if err == nil {
			cc.lastDataSeq.Store(seq)
			return
		}
		select {
		case <-cc.closeCh:
			return
		case <-time.After(300 * time.Millisecond):
		}
	}
	// Чанк не доставлен после всех ретраев — туннель деградировал (CDN умер,
	// соединение разорвано, блокировка ТСПУ). Гасим конн: yamux-потоки получают
	// EOF мгновенно, пул перестраивается — при сериях сбоев дайла на следующем
	// живом CDN (с EmulateVisit). Раньше здесь конн не закрывался — потоки
	// зависали, а пул считал слот здоровым.
	cc.Close()
}

// rotLifetime — случайный срок жизни текущего GET в [rotMin, rotMax].
func (cc *packetClientConn) rotLifetime() time.Duration {
	if cc.rotMax <= cc.rotMin {
		return cc.rotMin
	}
	return cc.rotMin + time.Duration(packetRandInt(0, int((cc.rotMax-cc.rotMin)/time.Second)))*time.Second
}

// runDownlinkLoop бесконечно открывает GET с offset (Zero-Drop Session Resumption).
// Каждый GET живёт ограниченное случайное время (rotMin–rotMax, по умолчанию 45–55 c):
// клиент ротирует GET сам, до принудительных таймаутов CDN — натурально для HLS-плеера.
func (cc *packetClientConn) runDownlinkLoop(ctx context.Context) {
	defer cc.downReorder.Close()

	offset := uint64(0)
	for {
		if cc.closed.Load() || ctx.Err() != nil {
			return
		}
		token := proto.PacketGETToken(cc.keys.S2C, cc.sid, offset)
		getBase, cancelBase := context.WithCancel(ctx)
		cc.curCancelMu.Lock()
		cc.curCancel = cancelBase
		cc.curCancelMu.Unlock()
		// ВАЖНО: контекст отменяется ТОЛЬКО после полного чтения тела — отмена
		// ctx запроса в HTTP/2 рвёт stream (RST) и убивает чтение кадров.
		getStarted := time.Now()
		resp, err := cc.tr.PacketGET(getBase, cc.sess, cc.sidHex, offset, token)
		if err != nil {
			cancelBase()
			// Обрыв GET (Cloudflare-таймаут, смена сети Wi-Fi ↔ 4G) — повторяем
			// с тем же sid и offset. yamux-сессию это не затрагивает.
			select {
			case <-ctx.Done():
				return
			case <-cc.closeCh:
				return
			case <-time.After(packetGETRetryPause):
			}
			continue
		}

		// Читаем кадры до конца стрима (сервер закрывает через 45–90 c или клиент ротирует сам).
		frames := 0
		for {
			seq, data, rerr := cc.keys.ReadDownlinkFrame(resp.Body)
			if rerr != nil {
				break
			}
			frames++
			cc.ackCounter.Store(seq + 1)
			cc.downReorder.Push(seq, data)
		}
		_ = resp.Body.Close()
		cancelBase()
		// GET кончился мгновенно и без единого кадра — сервер ответил нам
		// полным ответом (заголовки пришли), но без кадров: кольцо закрыто
		// (квота/kick/reaper), sid выброшен из реестра или ответ — decoy.
		// Живой held-GET так не кончается никогда (его срок ≥ rotMin).
		// Гасим клиентский конн: yamux получает EOF, потоки обрываются мгновенно,
		// пул поднимет сессию заново (на этом же или другом CDN).
		// Сетевой обрыв, наоборот, НЕ даёт полного ответа: Do() вернёт ошибку
		// или кадры оборвутся посреди потока — это ветка retry ниже.
		if frames == 0 && time.Since(getStarted) < cc.earlyGetThreshold() {
			cc.Close()
			return
		}
		// Новый GET продолжит с последнего непрерывно полученного кадра —
		// ни один байт не теряется (Zero-Drop).
		offset = cc.downReorder.Next()
	}
}

// earlyGetThreshold — порог «GET умер раньше естественной ротации».
// Живой сервер держит GET не меньше rotMin; всё, что кончилось заметно раньше
// и без кадров, означает смерть сессии на сервере.
func (cc *packetClientConn) earlyGetThreshold() time.Duration {
	t := cc.rotMin - 2*time.Second
	if t > 10*time.Second || t <= 0 {
		t = 10 * time.Second
	}
	return t
}

// forceCutDownlink принудительно рвёт текущий downlink-GET (имитация Cloudflare-cut
// и тестов); клиент молча переоткрывает GET с прежним offset.
func (cc *packetClientConn) forceCutDownlink() {
	cc.curCancelMu.Lock()
	cancel := cc.curCancel
	cc.curCancelMu.Unlock()
	if cancel != nil {
		cancel()
	}
}

// Read отдаёт упорядоченные downlink-данные (клиент читает ответ сервера).
func (cc *packetClientConn) Read(p []byte) (int, error) {
	cc.readMu.Lock()
	defer cc.readMu.Unlock()

	for len(cc.readRemain) == 0 {
		if cc.closed.Load() {
			return 0, io.EOF
		}
		var (
			chunk []byte
			ok    bool
		)
		select {
		case chunk, ok = <-cc.downOut:
			if !ok {
				return 0, io.EOF
			}
		case <-cc.closeCh:
			return 0, io.EOF
		}
		cc.readRemain = chunk
	}
	n := copy(p, cc.readRemain)
	cc.readRemain = cc.readRemain[n:]
	return n, nil
}

var _ net.Conn = (*packetYamuxConn)(nil)

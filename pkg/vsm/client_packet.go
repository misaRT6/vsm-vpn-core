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
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"vsm-core/pkg/camouflage"
	"vsm-core/pkg/proto"
)

const (
	// packetInFlightWindow — максимум одновременных uplink-POST на один туннель.
	packetInFlightWindow = 8

	// packetMaxQueueChunks — жёсткий лимит FIFO-очереди исходящих чанков (ограничение памяти).
	packetMaxQueueChunks = 64

	// packetPOSTRetry — число попыток одного POST (с паузой 300 мс между ними).
	packetPOSTRetry = 30

	// packetGETRetryPause — пауза между попытками переоткрытия downlink-GET.
	packetGETRetryPause = 400 * time.Millisecond

	// packetClientStallTimeout — таймаут застрявшего пакета в клиентском reorder.
	packetClientStallTimeout = 8 * time.Second

	// packetHandshakeTimeout — сколько ждём ответ на handshake-POST.
	packetHandshakeTimeout = 20 * time.Second

	// packetDefaultDrainTimeout — общий бюджет времени graceful Close() (включая in-flight POST).
	packetDefaultDrainTimeout = 2 * time.Second
)

var (
	// ErrDrainTimeout возвращается из Close(), если буферизованные данные или
	// close-маркер не удалось доставить за общий бюджет drainTimeout.
	ErrDrainTimeout = errors.New("packet-up close drain timeout")

	// ErrAborted возвращается из Close(), если соединение было принудительно
	// прервано через Abort() до завершения drain.
	ErrAborted = errors.New("packet-up connection aborted")
)

const (
	packetStateOpen    int32 = 0
	packetStateClosing int32 = 1
	packetStateClosed  int32 = 2
)

type queuedChunk struct {
	seq  uint64
	data []byte
}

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

	// writeMu сериализует перекрывающиеся вызовы Write(), гарантируя неделимость
	// и строгий порядок байт без смешивания двух параллельных Write.
	writeMu sync.Mutex

	// mu — единый владелец состояния, bounded FIFO-очереди, seq и deadlines.
	// Сетевой I/O никогда не выполняется под mu.
	mu              sync.Mutex
	state           int32
	pending         []byte        // накопитель мелких записей (< PacketMinChunkSize)
	queue           []queuedChunk // bounded FIFO (<= packetMaxQueueChunks)
	nextSeq         uint64        // seq=0 занят handshake; данные начинаются с 1
	writeDeadline   time.Time
	writeDeadlineCh chan struct{}
	readDeadline    time.Time
	readDeadlineCh  chan struct{}
	uplinkStarted   bool
	drainTimeout    time.Duration
	drainDeadline   time.Time
	drainCancel     context.CancelFunc
	uplinkCancel    context.CancelFunc
	closeErr        error
	abortClosed     bool
	doneClosed      bool

	// Сигнальные каналы bounded FIFO (буфер 1, неблокирующее пробуждение).
	notEmpty chan struct{}
	notFull  chan struct{}

	// Жизненный цикл:
	//   closingCh — закрывается при Open -> Closing/Closed (запрет новых Write);
	//   abortCh   — закрывается при Abort() или в finalize() (мгновенный стоп);
	//   doneCh    — закрывается в finalize() после завершения drain/abort.
	closingCh chan struct{}
	abortCh   chan struct{}
	doneCh    chan struct{}

	// workersWg / workersDone — явное отслеживание завершения фоновых воркеров.
	workersWg     sync.WaitGroup
	workersDone   chan struct{}
	workersClosed atomic.Bool

	// onAccept — опциональный тестовый hook, вызывается под mu в точке принятия байт.
	onAccept func([]byte)

	lastDataSeq   atomic.Uint64 // последний успешно отправленный data-seq (для ack-only POST)
	lastAckSent   atomic.Uint64 // последний подтверждённый сервером ack (дедупликация)
	ackCounter    atomic.Uint64 // последний непрерывно полученный downlink-кадр (для ?a=)
	firstGetReady chan error    // сигнал готовности первого downlink-GET (nil = HTTP 200)
	firstGetOnce  sync.Once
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
	if runCtx == nil {
		runCtx = context.Background()
	}
	cc := &packetClientConn{
		sid:             sid,
		sidHex:          sidHex,
		sess:            sess,
		tr:              tr,
		keys:            keys,
		runCtx:          runCtx,
		rotMin:          rotMin,
		rotMax:          rotMax,
		downReorder:     proto.NewReorderBuffer(0, proto.MaxReorderWindow, packetClientStallTimeout, 512),
		nextSeq:         1,
		writeDeadlineCh: make(chan struct{}),
		readDeadlineCh:  make(chan struct{}),
		drainTimeout:    packetDefaultDrainTimeout,
		notEmpty:        make(chan struct{}, 1),
		notFull:         make(chan struct{}, 1),
		closingCh:       make(chan struct{}),
		abortCh:         make(chan struct{}),
		doneCh:          make(chan struct{}),
		workersDone:     make(chan struct{}),
		firstGetReady:   make(chan error, 1),
	}
	cc.downOut = cc.downReorder.Out()
	return cc
}

// startWorkers запускает фоновые воркеры uplink/ack с отслеживанием через workersWg.
func (cc *packetClientConn) startWorkers(withDownlink bool, getCtx context.Context) {
	cc.mu.Lock()
	if cc.uplinkStarted {
		cc.mu.Unlock()
		return
	}
	cc.uplinkStarted = true
	cc.mu.Unlock()

	if withDownlink {
		cc.workersWg.Add(1)
		go func() {
			defer cc.workersWg.Done()
			cc.runDownlinkLoop(getCtx)
		}()
	}

	cc.workersWg.Add(2)
	go func() {
		defer cc.workersWg.Done()
		cc.runUplinkLoop()
	}()
	go func() {
		defer cc.workersWg.Done()
		cc.runAckTicker()
	}()

	go func() {
		cc.workersWg.Wait()
		if cc.workersClosed.CompareAndSwap(false, true) {
			close(cc.workersDone)
		}
	}()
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
		cc.Abort()
		return nil, fmt.Errorf("packet-up handshake failed: %w", err)
	}

	tunnel := &packetTunnel{conn: cc}
	cc.tunnelRef = tunnel

	// Downlink-цикл: бесконечные GET с resumption по offset (Zero-Drop).
	getCtx, getCancel := context.WithCancel(runCtx)
	tunnel.getCancel = getCancel
	cc.workersWg.Add(1)
	go func() {
		defer cc.workersWg.Done()
		cc.runDownlinkLoop(getCtx)
	}()

	// Подтверждаем работоспособность обоих направлений (downlink GET открылся),
	// прежде чем публиковать слот в yamux-пул.
	select {
	case gerr := <-cc.firstGetReady:
		if gerr != nil {
			cc.Abort()
			return nil, fmt.Errorf("packet-up downlink failed: %w", gerr)
		}
	case <-hsCtx.Done():
		cc.Abort()
		return nil, fmt.Errorf("packet-up downlink timeout: %w", hsCtx.Err())
	}

	// Запускаем uplink и ack воркеры (downlink уже запущен выше).
	cc.startWorkers(false, getCtx)

	yamuxConn := &packetYamuxConn{client: cc}
	slot, err := c.wrapYamuxClient(yamuxConn)
	if err != nil {
		cc.Abort()
		return nil, err
	}
	// При закрытии yamux-сессии гасим оба цикла (poll IsClosed — у yamux нет Done()).
	go func() {
		for {
			select {
			case <-cc.abortCh:
				return
			case <-getCtx.Done():
				return
			case <-time.After(500 * time.Millisecond):
			}
			if slot.sess.IsClosed() {
				_ = cc.Close()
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

// BeginCloseBudget includes the shaper's final flush without closing writes yet.
func (y *packetYamuxConn) BeginCloseBudget() time.Time {
	y.client.mu.Lock()
	defer y.client.mu.Unlock()
	return y.client.beginCloseBudgetLocked()
}

func (cc *packetClientConn) beginCloseBudgetLocked() time.Time {
	if cc.drainDeadline.IsZero() {
		timeout := cc.drainTimeout
		if timeout <= 0 {
			timeout = packetDefaultDrainTimeout
		}
		cc.drainDeadline = time.Now().Add(timeout)
	}
	return cc.drainDeadline
}

func (y *packetYamuxConn) Read(p []byte) (int, error)         { return y.client.Read(p) }
func (y *packetYamuxConn) Write(p []byte) (int, error)        { return y.client.Write(p) }
func (y *packetYamuxConn) Close() error                       { return y.client.Close() }
func (y *packetYamuxConn) LocalAddr() net.Addr                { return y.client.LocalAddr() }
func (y *packetYamuxConn) RemoteAddr() net.Addr               { return y.client.RemoteAddr() }
func (y *packetYamuxConn) SetDeadline(t time.Time) error      { return y.client.SetDeadline(t) }
func (y *packetYamuxConn) SetReadDeadline(t time.Time) error  { return y.client.SetReadDeadline(t) }
func (y *packetYamuxConn) SetWriteDeadline(t time.Time) error { return y.client.SetWriteDeadline(t) }

// packetClientAddr — минимальный net.Addr клиента packet-up.
type packetClientAddr string

func (a packetClientAddr) Network() string { return "vsm-packet" }
func (a packetClientAddr) String() string  { return string(a) }

func (cc *packetClientConn) LocalAddr() net.Addr  { return packetClientAddr("packet-up-client") }
func (cc *packetClientConn) RemoteAddr() net.Addr { return packetClientAddr(cc.sidHex[:12]) }

func (cc *packetClientConn) SetDeadline(t time.Time) error {
	_ = cc.SetReadDeadline(t)
	_ = cc.SetWriteDeadline(t)
	return nil
}

func (cc *packetClientConn) SetReadDeadline(t time.Time) error {
	cc.mu.Lock()
	cc.readDeadline = t
	close(cc.readDeadlineCh)
	cc.readDeadlineCh = make(chan struct{})
	cc.mu.Unlock()
	return nil
}

func (cc *packetClientConn) SetWriteDeadline(t time.Time) error {
	cc.mu.Lock()
	cc.writeDeadline = t
	close(cc.writeDeadlineCh)
	cc.writeDeadlineCh = make(chan struct{})
	cc.mu.Unlock()
	return nil
}

func (cc *packetClientConn) signalNotEmpty() {
	select {
	case cc.notEmpty <- struct{}{}:
	default:
	}
}

func (cc *packetClientConn) signalNotFull() {
	select {
	case cc.notFull <- struct{}{}:
	default:
	}
}

func (cc *packetClientConn) closeAbortLocked() {
	if cc.abortClosed {
		return
	}
	cc.abortClosed = true
	close(cc.abortCh)
	cc.downReorder.Close()
	if cc.tunnelRef != nil && cc.tunnelRef.getCancel != nil {
		cc.tunnelRef.getCancel()
	}
}

func (cc *packetClientConn) closeDoneLocked() {
	if cc.doneClosed {
		return
	}
	cc.doneClosed = true
	close(cc.doneCh)
}

func (cc *packetClientConn) finalize(err error) {
	cc.mu.Lock()
	if cc.state == packetStateOpen {
		close(cc.closingCh)
	}
	cc.state = packetStateClosed
	if cc.closeErr == nil && err != nil {
		cc.closeErr = err
	}
	if cc.uplinkCancel != nil {
		cc.uplinkCancel()
	}
	cc.closeAbortLocked()
	cc.closeDoneLocked()
	cc.mu.Unlock()
}

// Close выполняет graceful закрытие с общим бюджетом drainTimeout:
// запрещает новые Write, досылает принятые буферизованные данные (queue + pending)
// и close-маркер, после чего освобождает транспорт. Повторные Close() ждут
// завершения первого и возвращают сохранённый результат.
func (cc *packetClientConn) Close() error {
	cc.mu.Lock()
	if cc.state == packetStateOpen {
		cc.state = packetStateClosing
		cc.beginCloseBudgetLocked()
		close(cc.closingCh)
		cc.signalNotEmpty()
		if !cc.uplinkStarted {
			cc.state = packetStateClosed
			cc.closeAbortLocked()
			cc.closeDoneLocked()
			if cc.workersClosed.CompareAndSwap(false, true) {
				close(cc.workersDone)
			}
		}
	}
	cc.mu.Unlock()

	<-cc.doneCh

	cc.mu.Lock()
	err := cc.closeErr
	cc.mu.Unlock()
	return err
}

// Abort немедленно прерывает соединение без ожидания drain (fail-fast).
func (cc *packetClientConn) Abort() {
	cc.abortAsync()
	<-cc.doneCh
}

// abortAsync инициирует немедленную остановку без ожидания doneCh (безопасно
// вызывать изнутри воркеров runUplinkLoop/runDownlinkLoop без self-deadlock).
func (cc *packetClientConn) abortAsync() {
	cc.mu.Lock()
	if cc.doneClosed {
		cc.mu.Unlock()
		return
	}
	if cc.state == packetStateOpen {
		close(cc.closingCh)
	}
	cc.state = packetStateClosed
	if cc.closeErr == nil {
		cc.closeErr = ErrAborted
	}
	if cc.drainCancel != nil {
		cc.drainCancel()
	}
	if cc.uplinkCancel != nil {
		cc.uplinkCancel()
	}
	cc.closeAbortLocked()
	cc.signalNotEmpty()
	if !cc.uplinkStarted {
		cc.closeDoneLocked()
		if cc.workersClosed.CompareAndSwap(false, true) {
			close(cc.workersDone)
		}
	}
	cc.mu.Unlock()
}

func (cc *packetClientConn) waitClosed() <-chan struct{} { return cc.abortCh }

// Write режет исходящий поток на чанки до PacketMinChunkSize и помещает их в
// bounded FIFO-очередь со строгим монотонным seq под mu. Возвращает точное число
// принятых байт; при частичном принятии всегда возвращает ненулевую ошибку.
func (cc *packetClientConn) Write(p []byte) (int, error) {
	cc.writeMu.Lock()
	defer cc.writeMu.Unlock()

	total := 0
	for len(p) > 0 {
		cc.mu.Lock()
		if cc.state != packetStateOpen {
			cc.mu.Unlock()
			return total, net.ErrClosed
		}
		if !cc.writeDeadline.IsZero() && !time.Now().Before(cc.writeDeadline) {
			cc.mu.Unlock()
			return total, os.ErrDeadlineExceeded
		}
		space := proto.PacketMinChunkSize - len(cc.pending)
		if len(p) < space {
			// Всё помещается в pending без постановки в queue — мгновенное принятие.
			cc.pending = append(cc.pending, p...)
			if cc.onAccept != nil {
				cc.onAccept(p)
			}
			total += len(p)
			cc.mu.Unlock()
			return total, nil
		}
		// Для постановки полного чанка нужен свободный слот в bounded FIFO.
		if len(cc.queue) >= packetMaxQueueChunks {
			dl := cc.writeDeadline
			dlCh := cc.writeDeadlineCh
			cc.mu.Unlock()

			if err := cc.waitWriteSlot(dl, dlCh); err != nil {
				return total, err
			}
			continue
		}
		take := space
		cc.pending = append(cc.pending, p[:take]...)
		if cc.onAccept != nil {
			cc.onAccept(p[:take])
		}
		chunk := cc.pending
		cc.pending = nil
		seq := cc.nextSeq
		cc.nextSeq++
		cc.queue = append(cc.queue, queuedChunk{seq: seq, data: chunk})
		cc.signalNotEmpty()
		cc.mu.Unlock()

		total += take
		p = p[take:]
	}
	return total, nil
}

func (cc *packetClientConn) waitWriteSlot(dl time.Time, dlCh chan struct{}) error {
	var timer *time.Timer
	var timerC <-chan time.Time
	if !dl.IsZero() {
		rem := time.Until(dl)
		if rem <= 0 {
			return os.ErrDeadlineExceeded
		}
		timer = time.NewTimer(rem)
		defer timer.Stop()
		timerC = timer.C
	}
	select {
	case <-cc.notFull:
		return nil
	case <-dlCh:
		return nil
	case <-timerC:
		return os.ErrDeadlineExceeded
	case <-cc.closingCh:
		return net.ErrClosed
	case <-cc.abortCh:
		return net.ErrClosed
	}
}

// flushPending переносит накопленный хвост pending в bounded FIFO под единым mu.
// При полной очереди или закрытии оставляет pending нетронутым, не нарушая порядок.
func (cc *packetClientConn) flushPending() {
	cc.mu.Lock()
	if cc.state != packetStateOpen || len(cc.pending) == 0 || len(cc.queue) >= packetMaxQueueChunks {
		cc.mu.Unlock()
		return
	}
	chunk := cc.pending
	cc.pending = nil
	seq := cc.nextSeq
	cc.nextSeq++
	cc.queue = append(cc.queue, queuedChunk{seq: seq, data: chunk})
	cc.signalNotEmpty()
	cc.mu.Unlock()
}

// popQueue извлекает следующий чанк из bounded FIFO.
func (cc *packetClientConn) popQueue() (item queuedChunk, ok bool, state int32) {
	cc.mu.Lock()
	if len(cc.queue) > 0 {
		item = cc.queue[0]
		cc.queue = cc.queue[1:]
		if len(cc.queue) == 0 {
			cc.queue = nil
		}
		cc.signalNotFull()
		st := cc.state
		cc.mu.Unlock()
		return item, true, st
	}
	st := cc.state
	cc.mu.Unlock()
	return queuedChunk{}, false, st
}

// runUplinkLoop шлёт чанки параллельными независимыми POST с ретраями и
// управляет bounded drain при graceful Close().
func (cc *packetClientConn) runUplinkLoop() {
	var wg sync.WaitGroup
	sem := make(chan struct{}, packetInFlightWindow)

	uplinkCtx, uplinkCancel := context.WithCancel(cc.runCtx)
	cc.mu.Lock()
	cc.uplinkCancel = uplinkCancel
	cc.mu.Unlock()
	defer uplinkCancel()

	// Наблюдатель простоя: досылает накопленный хвост < 32 КБ каждые 10 мс.
	flushDone := make(chan struct{})
	go func() {
		defer close(flushDone)
		ticker := time.NewTicker(10 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-cc.closingCh:
				return
			case <-cc.abortCh:
				return
			case <-ticker.C:
				cc.flushPending()
			}
		}
	}()

	for {
		item, ok, st := cc.popQueue()
		if ok && st == packetStateOpen {
			wg.Add(1)
			select {
			case sem <- struct{}{}:
			case <-cc.closingCh:
				// Return the reserved item before entering the bounded drain.
				wg.Done()
				cc.mu.Lock()
				cc.queue = append([]queuedChunk{item}, cc.queue...)
				cc.mu.Unlock()
				continue
			case <-cc.abortCh:
				wg.Done()
				wg.Wait()
				<-flushDone
				cc.finalize(ErrAborted)
				return
			}
			go func(it queuedChunk) {
				defer wg.Done()
				defer func() { <-sem }()
				cc.sendChunkWithRetry(uplinkCtx, it.seq, it.data)
			}(item)
			continue
		}
		if ok && st == packetStateClosing {
			// Вернём элемент в голову очереди и перейдём в единый drain-путь ниже.
			cc.mu.Lock()
			cc.queue = append([]queuedChunk{item}, cc.queue...)
			cc.mu.Unlock()
		}
		if st == packetStateClosed {
			uplinkCancel()
			wg.Wait()
			<-flushDone
			cc.finalize(ErrAborted)
			return
		}
		if st == packetStateClosing {
			<-flushDone
			drainErr := cc.runGracefulDrain(uplinkCancel, &wg, sem)
			cc.finalize(drainErr)
			return
		}

		// Очередь пуста и состояние Open — ждём данных или закрытия.
		select {
		case <-cc.notEmpty:
		case <-cc.closingCh:
		case <-cc.abortCh:
		}
	}
}

// runGracefulDrain выполняет ограниченную по времени (drainTimeout) отправку всех
// принятых данных (in-flight POST + queue + pending) и close-маркера.
func (cc *packetClientConn) runGracefulDrain(uplinkCancel context.CancelFunc, wg *sync.WaitGroup, sem chan struct{}) error {
	cc.mu.Lock()
	drainCtx, drainCancel := context.WithDeadline(cc.runCtx, cc.drainDeadline)
	cc.drainCancel = drainCancel
	// Забираем остаток pending напрямую в конец queue с новым seq.
	if len(cc.pending) > 0 {
		seq := cc.nextSeq
		cc.nextSeq++
		cc.queue = append(cc.queue, queuedChunk{seq: seq, data: cc.pending})
		cc.pending = nil
	}
	aborted := cc.state == packetStateClosed
	cc.mu.Unlock()
	defer drainCancel()

	if aborted {
		uplinkCancel()
		wg.Wait()
		return ErrAborted
	}

	// Единый общий бюджет: если drainCtx истёк (или вызван Abort()), отменяем
	// также все ранее запущенные in-flight POST-ы, чтобы Close() не завис.
	stopWatch := make(chan struct{})
	go func() {
		select {
		case <-drainCtx.Done():
			uplinkCancel()
		case <-cc.abortCh:
			drainCancel()
			uplinkCancel()
		case <-stopWatch:
		}
	}()
	defer close(stopWatch)

	var (
		errMu    sync.Mutex
		firstErr error
	)
	recordErr := func(err error) {
		if err == nil {
			return
		}
		errMu.Lock()
		if firstErr == nil {
			firstErr = err
		}
		errMu.Unlock()
	}

	// Отправляем все оставшиеся чанки очереди в рамках общего drainCtx.
	for {
		item, ok, _ := cc.popQueue()
		if !ok {
			break
		}
		select {
		case sem <- struct{}{}:
		case <-drainCtx.Done():
			recordErr(ErrDrainTimeout)
			goto waitInFlight
		case <-cc.abortCh:
			recordErr(ErrAborted)
			goto waitInFlight
		}
		wg.Add(1)
		go func(it queuedChunk) {
			defer wg.Done()
			defer func() { <-sem }()
			if err := cc.sendChunkOnce(drainCtx, it.seq, it.data); err != nil {
				recordErr(err)
			}
		}(item)
	}

waitInFlight:
	wg.Wait()

	// Проверяем, не был ли вызван Abort() во время ожидания.
	cc.mu.Lock()
	wasAborted := cc.state == packetStateClosed
	cc.mu.Unlock()
	if wasAborted {
		return ErrAborted
	}

	if firstErr == nil && drainCtx.Err() == nil {
		if err := cc.sendCloseMarker(drainCtx); err != nil {
			recordErr(err)
		}
	}

	if firstErr != nil {
		if errors.Is(drainCtx.Err(), context.DeadlineExceeded) {
			return ErrDrainTimeout
		}
		return firstErr
	}
	if errors.Is(drainCtx.Err(), context.DeadlineExceeded) {
		return ErrDrainTimeout
	}
	return drainCtx.Err()
}

// sendChunkOnce отправляет один чанк за одну попытку (используется при graceful drain).
func (cc *packetClientConn) sendChunkOnce(ctx context.Context, seq uint64, chunk []byte) error {
	wire := cc.keys.SealUplink(seq, proto.EncodePacketMsg(proto.PacketMsgData, chunk))
	ack := cc.ackCounter.Load()
	if err := cc.tr.PacketPOST(ctx, cc.sess, cc.sidHex, seq, ack, wire); err != nil {
		return err
	}
	cc.lastDataSeq.Store(seq)
	return nil
}

// sendCloseMarker шлёт пустой uplink-пакет (PacketMsgClose) — сигнал серверу закрыть сессию.
func (cc *packetClientConn) sendCloseMarker(ctx context.Context) error {
	cc.mu.Lock()
	seq := cc.nextSeq
	cc.nextSeq++
	cc.mu.Unlock()
	wire := cc.keys.SealUplink(seq, proto.EncodePacketMsg(proto.PacketMsgClose, nil))
	return cc.tr.PacketPOST(ctx, cc.sess, cc.sidHex, seq, cc.ackCounter.Load(), wire)
}

// runAckTicker шлёт ack-only POST, когда downlink-кадры продвигаются, а данные
// uplink уже не идут: без этого кольцевой буфер сервера заполняется неоттверждёнными
// кадрами и Write блокируется навсегда (ack-путь должен жить независимо от данных).
func (cc *packetClientConn) runAckTicker() {
	ticker := time.NewTicker(200 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-cc.closingCh:
			return
		case <-cc.abortCh:
			return
		case <-ticker.C:
		}
		ack := cc.ackCounter.Load()
		lastSeq := cc.lastDataSeq.Load()
		if ack == 0 || lastSeq == 0 || cc.lastAckSent.Load() == ack {
			continue
		}
		wire := cc.keys.SealUplink(lastSeq, proto.EncodePacketMsg(proto.PacketMsgData, nil))
		ctx, cancel := context.WithTimeout(cc.runCtx, 5*time.Second)
		err := cc.tr.PacketPOST(ctx, cc.sess, cc.sidHex, lastSeq, ack, wire)
		cancel()
		if err == nil {
			cc.lastAckSent.Store(ack)
		}
	}
}

// sendChunkWithRetry шлёт один чанк до успеха (независимый POST можно повторять
// сколько угодно — повторная доставка гасится reorder-ом сервера как дубликат).
func (cc *packetClientConn) sendChunkWithRetry(uplinkCtx context.Context, seq uint64, chunk []byte) {
	wire := cc.keys.SealUplink(seq, proto.EncodePacketMsg(proto.PacketMsgData, chunk))
	ack := cc.ackCounter.Load()

	for attempt := 0; attempt < packetPOSTRetry; attempt++ {
		if uplinkCtx.Err() != nil {
			return
		}
		attemptCtx, cancel := context.WithTimeout(uplinkCtx, 30*time.Second)
		err := cc.tr.PacketPOST(attemptCtx, cc.sess, cc.sidHex, seq, ack, wire)
		cancel()
		if err == nil {
			cc.lastDataSeq.Store(seq)
			return
		}
		select {
		case <-uplinkCtx.Done():
			return
		case <-cc.abortCh:
			return
		case <-time.After(300 * time.Millisecond):
		}
	}
	// Чанк не доставлен после всех ретраев — туннель деградировал: fail-fast Abort.
	cc.abortAsync()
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
		select {
		case <-ctx.Done():
			return
		case <-cc.abortCh:
			return
		default:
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
			cc.firstGetOnce.Do(func() { cc.firstGetReady <- err })
			select {
			case <-ctx.Done():
				return
			case <-cc.abortCh:
				return
			case <-time.After(packetGETRetryPause):
			}
			continue
		}
		cc.firstGetOnce.Do(func() { cc.firstGetReady <- nil })

		// Читаем кадры до конца стрима (сервер закрывает через 45–90 c или клиент ротирует сам).
		frames := 0
		for {
			seq, data, rerr := cc.keys.ReadDownlinkFrame(resp.Body)
			if rerr != nil {
				break
			}
			frames++
			cc.downReorder.Push(seq, data)
			// Подтверждение отражает только непрерывно принятую последовательность.
			cc.ackCounter.Store(cc.downReorder.Next())
		}
		_ = resp.Body.Close()
		cancelBase()
		if frames == 0 && time.Since(getStarted) < cc.earlyGetThreshold() {
			cc.abortAsync()
			return
		}
		offset = cc.downReorder.Next()
	}
}

// earlyGetThreshold — порог «GET умер раньше естественной ротации».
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

// Read отдаёт упорядоченные downlink-данные с поддержкой SetReadDeadline.
func (cc *packetClientConn) Read(p []byte) (int, error) {
	cc.readMu.Lock()
	defer cc.readMu.Unlock()

	for {
		if len(cc.readRemain) != 0 {
			cc.mu.Lock()
			dl := cc.readDeadline
			cc.mu.Unlock()
			if !dl.IsZero() && !time.Now().Before(dl) {
				return 0, os.ErrDeadlineExceeded
			}
			break
		}
		select {
		case <-cc.abortCh:
			return 0, io.EOF
		default:
		}
		cc.mu.Lock()
		dl := cc.readDeadline
		dlCh := cc.readDeadlineCh
		cc.mu.Unlock()

		var timer *time.Timer
		var timerC <-chan time.Time
		if !dl.IsZero() {
			rem := time.Until(dl)
			if rem <= 0 {
				return 0, os.ErrDeadlineExceeded
			}
			timer = time.NewTimer(rem)
			timerC = timer.C
		}

		var (
			chunk []byte
			ok    bool
		)
		select {
		case chunk, ok = <-cc.downOut:
			if timer != nil {
				timer.Stop()
			}
			if !ok {
				return 0, io.EOF
			}
		case <-dlCh:
			if timer != nil {
				timer.Stop()
			}
			continue
		case <-timerC:
			return 0, os.ErrDeadlineExceeded
		case <-cc.downReorder.Done():
			if timer != nil {
				timer.Stop()
			}
			return 0, io.ErrUnexpectedEOF
		case <-cc.abortCh:
			if timer != nil {
				timer.Stop()
			}
			return 0, io.EOF
		}
		cc.readRemain = chunk
	}
	n := copy(p, cc.readRemain)
	cc.readRemain = cc.readRemain[n:]
	return n, nil
}

var _ net.Conn = (*packetYamuxConn)(nil)

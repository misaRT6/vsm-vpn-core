package proto

import (
	"context"
	"crypto/cipher"
	cryptorand "crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"strconv"
	"strings"
	"sync"
	"time"

	"math/rand/v2"

	"golang.org/x/crypto/chacha20poly1305"
)

// Packet-up (CDN-compatible split transport) wire helpers.
//
// Uplink  (client -> server): серия независимых HTTP/2 POST
//
//	{prefix}{channel}/{sid}/{seq}.ts?a={ackSeq}
//
//	тело = [4B BE sealedLen][sealed], sealed = AEAD(nonce=PacketNonce(0x11, seq))
//	над plain = [4B BE dataLen][data]; seq=0 несёт handshake-пакет в data.
//
// Downlink (server -> client): длинный GET
//
//	{prefix}{channel}/{sid}.ts?o={offset}&k={token}
//
//	кадры = [4B BE sealedLen][8B BE seq][sealed], sealed = AEAD(nonce=PacketNonce(0x12, seq))
//	над plain = [4B BE dataLen][data]. Сервер сам закрывает GET через 75–90 c.
//
// Префикс-байт nonce доменно отделяет packet-up от stream-one (0x01/0x02),
// поэтому используются те же SessionKeys AEAD без выделения сырых ключей.

const (
	PacketNonceUplink   byte = 0x11
	PacketNonceDownlink byte = 0x12

	// PacketMinChunkSize/PacketMaxChunkSize — размер uplink-пакета (тела POST).
	// 32–256 КБ проходит через буферизирующие CDN (Cloudflare) как обычный запрос.
	PacketMinChunkSize = 32 * 1024
	PacketMaxChunkSize = 256 * 1024

	// MaxReorderWindow — жёсткий лимит окна переупорядочивания (защита от OOM DoS).
	MaxReorderWindow = 64

	// MaxDownlinkRingBytes — жёсткий лимит памяти кольцевого буфера downlink на сессию.
	MaxDownlinkRingBytes = 2 * 1024 * 1024

	PacketSIDLen = 16 // 128-bit криптографически случайный идентификатор сессии
)

// PacketNonce строит AEAD-nonce: [prefix][4B нулей][8B LE seq].
func PacketNonce(prefix byte, seq uint64) [NonceSize]byte {
	var n [NonceSize]byte
	n[0] = prefix
	binary.LittleEndian.PutUint64(n[4:12], seq)
	return n
}

// SealPacket шифрует plain и добавляет 4-байтовый BE-префикс длины шифртекста
// (классический v2-формат: эпоха 0).
func SealPacket(aead cipher.AEAD, prefix byte, seq uint64, plain []byte) []byte {
	return SealPacketEpoch(aead, prefix, 0, seq, plain)
}

// SealPacketEpoch — v3-формат с явной эпохой ratchet-а в nonce.
func SealPacketEpoch(aead cipher.AEAD, prefix byte, epoch uint16, seq uint64, plain []byte) []byte {
	nonce := PacketNonceEpoch(prefix, epoch, seq)
	sealed := aead.Seal(nil, nonce[:], plain, nil)
	out := make([]byte, 4+len(sealed))
	binary.BigEndian.PutUint32(out[0:4], uint32(len(sealed)))
	copy(out[4:], sealed)
	return out
}

// OpenPacket расшифровывает sealed (без 4-байтового префикса) с nonce от seq
// (классический v2-формат: эпоха 0).
func OpenPacket(aead cipher.AEAD, prefix byte, seq uint64, sealed []byte) ([]byte, error) {
	return OpenPacketEpoch(aead, prefix, 0, seq, sealed)
}

// OpenPacketEpoch — v3-формат с явной эпохой ratchet-а в nonce.
func OpenPacketEpoch(aead cipher.AEAD, prefix byte, epoch uint16, seq uint64, sealed []byte) ([]byte, error) {
	nonce := PacketNonceEpoch(prefix, epoch, seq)
	plain, err := aead.Open(nil, nonce[:], sealed, nil)
	if err != nil {
		return nil, errors.New("packet aead open failed")
	}
	if len(plain) < 4 {
		return nil, errors.New("packet plain too short")
	}
	return plain, nil
}

// NewPacketSID генерирует криптографически случайный 128-bit идентификатор сессии.
func NewPacketSID() [PacketSIDLen]byte {
	var sid [PacketSIDLen]byte
	_, _ = cryptorand.Read(sid[:])
	return sid
}

// PacketGETToken строит аутентификатор GET-запроса: 16 байт AEAD-Seal от (sid, offset).
// Сервер пересчитывает то же значение — подделка GET без ключей сессии невозможна.
func PacketGETToken(aead cipher.AEAD, sid [PacketSIDLen]byte, offset uint64) string {
	var nonce [NonceSize]byte
	var tokenInput []byte
	tokenInput = append(tokenInput, "vsm-packet-get-token:"...)
	tokenInput = append(tokenInput, sid[:]...)
	sum := sha256.Sum256(tokenInput)
	copy(nonce[:], sum[:NonceSize])
	var msg [PacketSIDLen + 8]byte
	copy(msg[:PacketSIDLen], sid[:])
	binary.BigEndian.PutUint64(msg[PacketSIDLen:], offset)
	sealed := aead.Seal(nil, nonce[:], msg[:], nil)
	if len(sealed) < 16 {
		return ""
	}
	return hex.EncodeToString(sealed[:16])
}

// VerifyPacketGETToken проверяет токен GET за O(1).
func VerifyPacketGETToken(aead cipher.AEAD, sid [PacketSIDLen]byte, offset uint64, token string) bool {
	want := PacketGETToken(aead, sid, offset)
	if want == "" || token == "" {
		return false
	}
	// constant-time сравнение hex-строк фиксированной длины
	return len(token) == len(want) && subtleEqualStr(token, want)
}

func subtleEqualStr(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	var v byte
	for i := 0; i < len(a); i++ {
		v |= a[i] ^ b[i]
	}
	return v == 0
}

// ParsePacketPostPath разбирает путь uplink-POST "{prefix}{channel}/{sid}/{seq}.ts".
func ParsePacketPostPath(path, prefix string) (channel, sidHex string, seq uint64, ok bool) {
	rest, ok := strings.CutPrefix(path, prefix)
	if !ok {
		return "", "", 0, false
	}
	parts := strings.Split(rest, "/")
	if len(parts) != 3 {
		return "", "", 0, false
	}
	channel, sidHex, fname := parts[0], parts[1], parts[2]
	if channel == "" || !validPacketSID(sidHex) {
		return "", "", 0, false
	}
	if !strings.HasSuffix(fname, ".ts") {
		return "", "", 0, false
	}
	seq, err := strconv.ParseUint(strings.TrimSuffix(fname, ".ts"), 10, 63)
	if err != nil {
		return "", "", 0, false
	}
	return channel, sidHex, seq, true
}

// ParsePacketGetPath разбирает путь downlink-GET "{prefix}{channel}/{sid}.ts".
func ParsePacketGetPath(path, prefix string) (channel, sidHex string, ok bool) {
	rest, ok := strings.CutPrefix(path, prefix)
	if !ok {
		return "", "", false
	}
	parts := strings.Split(rest, "/")
	if len(parts) != 2 {
		return "", "", false
	}
	channel, fname := parts[0], parts[1]
	if channel == "" || !strings.HasSuffix(fname, ".ts") {
		return "", "", false
	}
	sidHex = strings.TrimSuffix(fname, ".ts")
	if !validPacketSID(sidHex) {
		return "", "", false
	}
	return channel, sidHex, true
}

func validPacketSID(s string) bool {
	if len(s) != PacketSIDLen*2 {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}

// ReorderBuffer собирает пакеты строго по seq с жёстким окном и таймаутом на застрявший пакет.
// Используется сервером (uplink-POST приходят не по порядку) и клиентом (downlink при
// перекрытии старого и нового GET). Delivery — строго упорядоченный поток в канал out.
// Пустые пакеты (keepalive) продвигают seq без доставки в канал.
type ReorderBuffer struct {
	window    int
	stall     time.Duration
	out       chan []byte
	closeOnce sync.Once
	closed    chan struct{}

	outMu   sync.Mutex // сериализует доставку в out без удержания mu
	mu      sync.Mutex
	next    uint64
	pending map[uint64][]byte
	gapSince time.Time // момент появления текущей дырки в pending (zero = дырок нет)
	skipped uint64
	stalled bool
}

// NewReorderBuffer создаёт буфер, начинающий доставку со стартового seq.
func NewReorderBuffer(startSeq uint64, window int, stall time.Duration, outDepth int) *ReorderBuffer {
	if window <= 0 {
		window = MaxReorderWindow
	}
	if outDepth <= 0 {
		outDepth = 256
	}
	r := &ReorderBuffer{
		window:  window,
		stall:   stall,
		out:     make(chan []byte, outDepth),
		closed:  make(chan struct{}),
		next:    startSeq,
		pending: make(map[uint64][]byte, window),
	}
	go r.runStallWatchdog()
	return r
}

// Out возвращает канал упорядоченных данных.
func (r *ReorderBuffer) Out() <-chan []byte { return r.out }

// Push принимает пакет; false = буфер закрыт, дубликат или вне окна.
// Порядок доставки в out защищён outMu, но блокирующая отправка выполняется
// БЕЗ удержания mu, поэтому runStallWatchdog никогда не блокируется.
func (r *ReorderBuffer) Push(seq uint64, data []byte) bool {
	select {
	case <-r.closed:
		return false
	default:
	}

	r.outMu.Lock()
	defer r.outMu.Unlock()

	r.mu.Lock()
	select {
	case <-r.closed:
		r.mu.Unlock()
		return false
	default:
	}
	if seq < r.next || seq >= r.next+uint64(r.window) {
		r.mu.Unlock()
		return false
	}
	if _, dup := r.pending[seq]; dup {
		r.mu.Unlock()
		return false
	}
	if len(r.pending) == 0 && seq > r.next {
		r.gapSince = time.Now()
	}
	r.pending[seq] = data
	ready := r.drainReadyLocked()
	r.mu.Unlock()

	for _, chunk := range ready {
		select {
		case r.out <- chunk:
		case <-r.closed:
			return true
		}
	}
	return true
}

// Pending возвращает число пакетов в буфере (для телеметрии/тестов).
func (r *ReorderBuffer) Pending() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.pending)
}

// Skipped возвращает число пропущенных (потерянных) seq после stall-таймаутов.
func (r *ReorderBuffer) Skipped() uint64 {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.skipped
}

// Stalled сообщает, был ли буфер закрыт из-за невосстановимого пропуска seq.
func (r *ReorderBuffer) Stalled() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.stalled
}

// Next возвращает следующий ожидаемый seq (граница непрерывно доставленных данных).
func (r *ReorderBuffer) Next() uint64 {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.next
}

func (r *ReorderBuffer) drainReadyLocked() [][]byte {
	var ready [][]byte
	advanced := false
	for {
		data, ok := r.pending[r.next]
		if !ok {
			break
		}
		delete(r.pending, r.next)
		r.next++
		advanced = true
		if len(data) > 0 {
			ready = append(ready, data)
		}
	}
	if len(r.pending) == 0 {
		r.gapSince = time.Time{}
	} else if advanced || r.gapSince.IsZero() {
		r.gapSince = time.Now()
	}
	return ready
}

// runStallWatchdog обнаруживает невосстановимый пропуск seq дольше stall-таймаута.
// В надёжном байтовом потоке (Yamux) пропускать дырки нельзя — это ломает
// фрейминг и портит все мультиплексированные потоки. При stall буфер помечается
// как stalled и закрывается, чтобы сессия чисто переподключилась.
func (r *ReorderBuffer) runStallWatchdog() {
	interval := r.stall / 2
	if interval <= 0 {
		interval = time.Second
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-r.closed:
			return
		case <-ticker.C:
		}
		r.mu.Lock()
		if len(r.pending) > 0 && !r.gapSince.IsZero() && time.Since(r.gapSince) > r.stall {
			r.stalled = true
			r.skipped++
			r.mu.Unlock()
			r.Close()
			return
		}
		r.mu.Unlock()
	}
}

// Done возвращает канал, закрываемый при остановке/stall буфера.
func (r *ReorderBuffer) Done() <-chan struct{} { return r.closed }

// Close останавливает watchdog и сигнализирует читателям о завершении.
func (r *ReorderBuffer) Close() {
	r.closeOnce.Do(func() { close(r.closed) })
}

// DownlinkRing — ограниченный буфер неоттверждённых downlink-кадров с жёстким
// лимитом памяти на сессию (Zero-Drop Resumption при переоткрытии GET).
// PushWait БЛОКИРУЕТСЯ при переполнении (backpressure в yamux/TCP), поэтому
// кадры никогда не вытесняются: при переподключении GET клиент получает всё
// с последнего подтверждённого offset без потерь. Освобождение памяти — только
// по подтверждению клиента (Ack из ?a= POST-ов или offset переоткрытого GET).
type DownlinkRing struct {
	maxBytes int

	mu      sync.Mutex
	entries map[uint64][]byte
	oldest  uint64 // seq старейшего ХРАНИМОГО кадра
	nextSeq uint64 // seq СЛЕДУЮЩЕГО кадра, который будет произведён
	bytes   int
	closed  bool
	notify  chan struct{} // закрывается и пересоздаётся при каждом Push/Ack/Close
}

func NewDownlinkRing(startSeq uint64, maxBytes int) *DownlinkRing {
	if maxBytes <= 0 {
		maxBytes = MaxDownlinkRingBytes
	}
	return &DownlinkRing{
		maxBytes: maxBytes,
		entries:  make(map[uint64][]byte),
		oldest:   startSeq,
		nextSeq:  startSeq,
		notify:   make(chan struct{}),
	}
}

// PushWait сохраняет кадр (полные wire-байты) под своим seq. Блокируется, пока
// буфер полон неоттверждённых кадров (backpressure до подтверждения клиента);
// кадры никогда не вытесняются — Zero-Drop гарантирован конструкцией.
func (d *DownlinkRing) PushWait(ctx context.Context, seq uint64, frame []byte) error {
	for {
		d.mu.Lock()
		if d.closed {
			d.mu.Unlock()
			return io.ErrClosedPipe
		}
		if seq != d.nextSeq {
			d.mu.Unlock()
			return errors.New("packet ring: out-of-order push")
		}
		// Пустой буфер принимает кадр любого размера (иначе возможен дедлок на
		// кадре больше лимита); непустой — только при свободном месте.
		if d.bytes == 0 || d.bytes+len(frame) <= d.maxBytes {
			frameCopy := append([]byte(nil), frame...)
			d.entries[seq] = frameCopy
			d.nextSeq++
			d.bytes += len(frameCopy)
			close(d.notify)
			d.notify = make(chan struct{})
			d.mu.Unlock()
			return nil
		}
		ch := d.notify
		d.mu.Unlock()

		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ch:
		}
	}
}

// Ack подтверждает получение клиентом кадров с seq < uptoExcl и освобождает
// их память. uptoExcl = последний непрерывно полученный кадр + 1 (из ?a= POST-ов
// или offset переоткрытого GET — оба доказывают фактическую доставку).
func (d *DownlinkRing) Ack(uptoExcl uint64) {
	d.mu.Lock()
	if uptoExcl > d.nextSeq {
		uptoExcl = d.nextSeq // защита от злонамеренно большого ack
	}
	freed := false
	for seq := d.oldest; seq < uptoExcl; seq++ {
		if f, ok := d.entries[seq]; ok {
			d.bytes -= len(f)
			delete(d.entries, seq)
			freed = true
		}
		d.oldest = seq + 1
	}
	var ch chan struct{}
	if freed {
		ch = d.notify
		d.notify = make(chan struct{})
		close(ch)
	}
	d.mu.Unlock()
}

// WaitFrame ждёт кадр с номером seq. Ошибки:
//   - errDownlinkGap: seq уже освобождён по подтверждению клиента (клиент
//     запросил кадр раньше собственного подтверждения — атака/баг)
//   - io.ErrClosedPipe: кольцо закрыто (сессия завершена)
var errDownlinkGap = errors.New("packet downlink frame evicted")

func (d *DownlinkRing) WaitFrame(ctx context.Context, seq uint64) ([]byte, error) {
	for {
		d.mu.Lock()
		// Вытеснение непрерывно от oldest: seq < oldest означает безвозвратный разрыв.
		if seq < d.oldest {
			d.mu.Unlock()
			return nil, errDownlinkGap
		}
		if f, ok := d.entries[seq]; ok {
			d.mu.Unlock()
			return f, nil
		}
		if d.closed {
			d.mu.Unlock()
			return nil, io.ErrClosedPipe
		}
		ch := d.notify
		d.mu.Unlock()

		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-ch:
		}
	}
}

func (d *DownlinkRing) NextSeq() uint64 {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.nextSeq
}

func (d *DownlinkRing) BufferedBytes() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.bytes
}

// Close закрывает кольцо: все ожидающие WaitFrame получают ошибку.
func (d *DownlinkRing) Close() {
	d.mu.Lock()
	defer d.mu.Unlock()
	if !d.closed {
		d.closed = true
		close(d.notify)
	}
}

// IsDownlinkGap сообщает, что запрошенный кадр уже вытеснен из кольца
// (клиент безнадёжно отстал больше чем на MaxDownlinkRingBytes).
func IsDownlinkGap(err error) bool {
	return errors.Is(err, errDownlinkGap)
}

// NewSessionKeysFromRaw строит SessionKeys из сырых HKDF-ключей (packet-up клиент
// выводит их детерминированно и не получает ack-кадр). Сессия v3 (ratchet-эпохи
// packet-up) помечается вызовавшим кодом: keys.V3 = true.
func NewSessionKeysFromRaw(c2sKey, s2cKey []byte) (*SessionKeys, error) {
	c2s, err := chacha20poly1305.New(c2sKey)
	if err != nil {
		return nil, err
	}
	s2c, err := chacha20poly1305.New(s2cKey)
	if err != nil {
		return nil, err
	}
	return finishSessionKeys(&SessionKeys{
		C2S:     c2s,
		S2C:     s2c,
		C2SRoot: append([]byte(nil), c2sKey...),
		S2CRoot: append([]byte(nil), s2cKey...),
	}), nil
}

// Эпоха ratchet-а для packet-up: v3-сессии кодируют эпоху в nonce, классические
// v2-клиенты всегда шлют эпоху 0 (полная совместимость проводного формата).
func (k *SessionKeys) uplinkEpoch(seq uint64) uint16 {
	if k.V3 {
		return PacketEpochOfSeq(seq)
	}
	return 0
}

// SealUplink шифрует uplink-пакет с учётом эпохи ratchet-а (v3) или без неё (v2).
func (k *SessionKeys) SealUplink(seq uint64, plain []byte) []byte {
	return SealPacketEpoch(k.C2SR, PacketNonceUplink, k.uplinkEpoch(seq), seq, plain)
}

// OpenUplink расшифровывает uplink-пакет с учётом эпохи ratchet-а.
func (k *SessionKeys) OpenUplink(seq uint64, sealed []byte) ([]byte, error) {
	return OpenPacketEpoch(k.C2SR, PacketNonceUplink, k.uplinkEpoch(seq), seq, sealed)
}

// SealDownlink шифрует downlink-кадр с учётом эпохи ratchet-а.
func (k *SessionKeys) SealDownlink(seq uint64, plain []byte) []byte {
	return SealDownlinkFrameEpoch(k.S2CR, k.uplinkEpoch(seq), seq, plain)
}

// ReadDownlinkFrame читает и расшифровывает downlink-кадр с учётом эпохи ratchet-а.
func (k *SessionKeys) ReadDownlinkFrame(r io.Reader) (uint64, []byte, error) {
	return readPacketDownlinkFrameEpoch(r, k.S2CR, k.V3)
}

// PacketChunkSize возвращает случайный размер uplink-чанка в диапазоне 32–256 КБ.
func PacketChunkSize() int {
	return PacketMinChunkSize + rand.IntN(PacketMaxChunkSize-PacketMinChunkSize+1)
}

// SealDownlinkFrame кодирует кадр downlink-GET: [4B BE sealedLen][8B BE seq][sealed]
// (классический v2-формат: эпоха 0).
func SealDownlinkFrame(aead cipher.AEAD, seq uint64, plain []byte) []byte {
	return SealDownlinkFrameEpoch(aead, 0, seq, plain)
}

// SealDownlinkFrameEpoch — v3-формат с явной эпохой ratchet-а в nonce.
func SealDownlinkFrameEpoch(aead cipher.AEAD, epoch uint16, seq uint64, plain []byte) []byte {
	nonce := PacketNonceEpoch(PacketNonceDownlink, epoch, seq)
	sealed := aead.Seal(nil, nonce[:], plain, nil)
	out := make([]byte, 4+8+len(sealed))
	binary.BigEndian.PutUint32(out[0:4], uint32(len(sealed)))
	binary.BigEndian.PutUint64(out[4:12], seq)
	copy(out[12:], sealed)
	return out
}

// MaxPacketFrameSealed — жёсткий потолок sealed-части downlink-кадра (защита от OOM DoS).
const MaxPacketFrameSealed = 8 + PacketMaxChunkSize + 4096

// ReadPacketDownlinkFrame читает один кадр downlink-GET и расшифровывает его
// (классический v2-формат: эпоха 0). Возвращает seq кадра и полезные данные.
func ReadPacketDownlinkFrame(r io.Reader, aead cipher.AEAD) (uint64, []byte, error) {
	return readPacketDownlinkFrameEpoch(r, aead, false)
}

func readPacketDownlinkFrameEpoch(r io.Reader, aead cipher.AEAD, useEpoch bool) (uint64, []byte, error) {
	var lenHdr [4]byte
	if _, err := io.ReadFull(r, lenHdr[:]); err != nil {
		return 0, nil, err
	}
	sealedLen := int(binary.BigEndian.Uint32(lenHdr[:]))
	if sealedLen < 16 || sealedLen > MaxPacketFrameSealed {
		return 0, nil, errors.New("packet downlink frame size out of bounds")
	}
	var seqHdr [8]byte
	if _, err := io.ReadFull(r, seqHdr[:]); err != nil {
		return 0, nil, err
	}
	seq := binary.BigEndian.Uint64(seqHdr[:])
	sealed := make([]byte, sealedLen)
	if _, err := io.ReadFull(r, sealed); err != nil {
		return 0, nil, err
	}
	epoch := uint16(0)
	if useEpoch {
		epoch = PacketEpochOfSeq(seq)
	}
	plain, err := OpenPacketEpoch(aead, PacketNonceDownlink, epoch, seq, sealed)
	if err != nil {
		return 0, nil, err
	}
	data, err := DecodePacketPlain(plain)
	if err != nil {
		return 0, nil, err
	}
	return seq, data, nil
}

// PacketMsgType — тип открытого текста packet-up сообщения: [1B type][4B len][data].
// Явный тип вместо эвристики «пустой payload»: close-маркер и ack-only ретрансляция
// криптографически различимы даже при параллельных POST, приходящих не по порядку.
type PacketMsgType uint8

const (
	PacketMsgData  PacketMsgType = 1
	PacketMsgClose PacketMsgType = 2
)

// EncodePacketMsg формирует открытый текст сообщения с явным типом.
func EncodePacketMsg(t PacketMsgType, data []byte) []byte {
	out := make([]byte, 5+len(data))
	out[0] = byte(t)
	binary.BigEndian.PutUint32(out[1:5], uint32(len(data)))
	copy(out[5:], data)
	return out
}

// DecodePacketMsg разбирает открытый текст с явным типом, возвращает тип и data.
func DecodePacketMsg(plain []byte) (PacketMsgType, []byte, error) {
	if len(plain) < 5 {
		return 0, nil, errors.New("packet msg short")
	}
	t := PacketMsgType(plain[0])
	n := int(binary.BigEndian.Uint32(plain[1:5]))
	if n > PacketMaxChunkSize+4096 || 5+n > len(plain) {
		return 0, nil, errors.New("packet msg length mismatch")
	}
	return t, plain[5 : 5+n], nil
}

// EncodePacketPlain формирует открытый текст пакета: [4B BE dataLen][data].
func EncodePacketPlain(data []byte) []byte {
	out := make([]byte, 4+len(data))
	binary.BigEndian.PutUint32(out[0:4], uint32(len(data)))
	copy(out[4:], data)
	return out
}

// DecodePacketPlain разбирает открытый текст пакета, возвращает data.
func DecodePacketPlain(plain []byte) ([]byte, error) {
	if len(plain) < 4 {
		return nil, errors.New("packet plain short")
	}
	n := int(binary.BigEndian.Uint32(plain[0:4]))
	if n > PacketMaxChunkSize+4096 || 4+n > len(plain) {
		return nil, errors.New("packet plain length mismatch")
	}
	return plain[4 : 4+n], nil
}

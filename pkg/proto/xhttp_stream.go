package proto

import (
	"crypto/cipher"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	mathrand "math/rand/v2"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

// WriteXHTTPHandshakeFrame кодирует handshake/ack пакет в [2B big-endian len][payload]
// для первого фрейма XHTTP HTTP/2 POST/Response потока.
func WriteXHTTPHandshakeFrame(w io.Writer, payload []byte) error {
	if len(payload) == 0 || len(payload) > 4096 {
		return errors.New("invalid xhttp handshake length")
	}
	var hdr [2]byte
	binary.BigEndian.PutUint16(hdr[:], uint16(len(payload)))
	buf := make([]byte, 2+len(payload))
	copy(buf[0:2], hdr[:])
	copy(buf[2:], payload)
	_, err := w.Write(buf)
	return err
}

// ReadXHTTPHandshakeFrame читает [2B big-endian len][payload] с защитой от OOM DoS.
func ReadXHTTPHandshakeFrame(r io.Reader, maxLen int) ([]byte, error) {
	if maxLen <= 0 || maxLen > 4096 {
		maxLen = 4096
	}
	var hdr [2]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	n := int(binary.BigEndian.Uint16(hdr[:]))
	if n < 32 || n > maxLen {
		return nil, errors.New("invalid xhttp handshake frame size")
	}
	payload := make([]byte, n)
	if _, err := io.ReadFull(r, payload); err != nil {
		return nil, err
	}
	return payload, nil
}

type dummyStreamAddr string

func (a dummyStreamAddr) Network() string { return "xhttp-h2" }
func (a dummyStreamAddr) String() string  { return string(a) }

// AEADStreamConn оборачивает двунаправленный HTTP/2 XHTTP поток (r/w + flush)
// в шифрованный net.Conn с тем же ChaCha20-Poly1305, padding-ом и 16 КБ HLS-профилем.
type AEADStreamConn struct {
	r          io.ReadCloser
	w          io.Writer
	flushFn    func()
	closeFn    func() error
	localAddr  net.Addr
	remoteAddr net.Addr

	sendAEAD   cipher.AEAD
	recvAEAD   cipher.AEAD
	sendSeq    uint64
	recvSeq    uint64
	sendNonce  [NonceSize]byte
	recvNonce  [NonceSize]byte
	writeMu    sync.Mutex
	readMu     sync.Mutex
	padRNG     *mathrand.ChaCha8
	readBuf    []byte
	readOffset int
	writeCount atomic.Uint64
	bytesSent  atomic.Int64
	bytesRecv  atomic.Int64

	// In-Session Forward Secrecy Ratchet (v3-сессии): ротация AEAD контрольным
	// кадром внутри шифрованного канала.
	keysV3     bool
	dirSend    byte
	dirRecv    byte
	rekey      rekeyState
	recvEpoch  uint32
	shaperProf atomic.Int32 // профиль паддинга (ShaperProfile enum), см. shaper.go

	hookMu    sync.RWMutex // защищает onTraffic: хук ставится после старта jitter-heartbeat горутины
	onTraffic func(sent, recv int64)
	closed    atomic.Bool
	closeOnce sync.Once
	stopHB    chan struct{}
}

func NewAEADStreamConn(
	r io.ReadCloser,
	w io.Writer,
	flushFn func(),
	closeFn func() error,
	remote string,
	isClient bool,
	keys *SessionKeys,
) *AEADStreamConn {
	var sendA, recvA cipher.AEAD
	var sPref, rPref byte
	if isClient {
		sendA = keys.C2S
		recvA = keys.S2C
		sPref = 0x01
		rPref = 0x02
	} else {
		sendA = keys.S2C
		recvA = keys.C2S
		sPref = 0x02
		rPref = 0x01
	}

	var rngSeed [32]byte
	_, _ = rand.Read(rngSeed[:])

	c := &AEADStreamConn{
		r:          r,
		w:          w,
		flushFn:    flushFn,
		closeFn:    closeFn,
		localAddr:  dummyStreamAddr("local"),
		remoteAddr: dummyStreamAddr(remote),
		sendAEAD:   sendA,
		recvAEAD:   recvA,
		padRNG:     mathrand.NewChaCha8(rngSeed),
		stopHB:     make(chan struct{}),
		keysV3:     keys.V3,
		dirSend:    sPref, // направление отправителя совпадает с префиксом его nonce
		dirRecv:    rPref,
		rekey:      newRekeyState(),
	}
	c.sendNonce[0] = sPref
	c.recvNonce[0] = rPref

	go c.runJitterHeartbeat()
	return c
}

func (c *AEADStreamConn) SetTrafficHook(fn func(sent, recv int64)) {
	c.hookMu.Lock()
	c.onTraffic = fn
	c.hookMu.Unlock()
}

func (c *AEADStreamConn) trafficHook() func(sent, recv int64) {
	c.hookMu.RLock()
	fn := c.onTraffic
	c.hookMu.RUnlock()
	return fn
}

func (c *AEADStreamConn) TrafficStats() (sent, recv int64) {
	return c.bytesSent.Load(), c.bytesRecv.Load()
}

func (c *AEADStreamConn) runJitterHeartbeat() {
	for {
		delay := time.Duration(cryptoRandInt(19_000, 53_000)) * time.Millisecond
		select {
		case <-c.stopHB:
			return
		case <-time.After(delay):
		}
		if err := c.sendFrame(nil, cryptoRandInt(48, 220)); err != nil {
			return
		}
	}
}

func (c *AEADStreamConn) fastRandInt(min, max int) int {
	if max <= min {
		return min
	}
	return min + int(c.padRNG.Uint64()%uint64(max-min+1))
}

func (c *AEADStreamConn) computePadLen(dataLen int, seq uint64) int {
	return computePadLenShared(c.padRNG, c.shaperProf.Load(), dataLen, seq)
}

func (c *AEADStreamConn) sendFrame(chunk []byte, forcedPad int) error {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()

	if c.closed.Load() {
		return net.ErrClosed
	}
	if c.sendSeq == math.MaxUint64 {
		return errors.New("send nonce space exhausted")
	}

	// In-Session ratchet (v3): ротация ключа отправителя перед очередным кадром —
	// контрольный кадр уходит текущим ключом, затем данные шифруются новым.
	if c.keysV3 && c.rekey.due(c.bytesSent.Load(), time.Now()) {
		if err := c.rekeySendLocked(); err != nil {
			return err
		}
	}

	seq := c.writeCount.Add(1)
	padLen := forcedPad
	if padLen < 0 {
		padLen = c.computePadLen(len(chunk), seq)
	}

	plainLen := FrameHdrSize + len(chunk) + padLen
	plainPtr := frameBufPool.Get().(*[]byte)
	plainBacking := *plainPtr
	if cap(plainBacking) < plainLen {
		plainBacking = make([]byte, plainLen)
		*plainPtr = plainBacking
	}
	defer frameBufPool.Put(plainPtr)
	plain := plainBacking[:plainLen]

	binary.BigEndian.PutUint16(plain[0:2], uint16(len(chunk)))
	copy(plain[2:], chunk)
	if padLen > 0 {
		_, _ = c.padRNG.Read(plain[2+len(chunk):])
	}

	binary.LittleEndian.PutUint64(c.sendNonce[4:12], c.sendSeq)
	c.sendSeq++

	// Формат кадра в HTTP/2 потоке: [4B big-endian sealedLen][sealed AEAD]
	needWire := 4 + plainLen + c.sendAEAD.Overhead()
	wirePtr := frameBufPool.Get().(*[]byte)
	wireBacking := *wirePtr
	if cap(wireBacking) < needWire {
		wireBacking = make([]byte, needWire)
		*wirePtr = wireBacking
	}
	defer frameBufPool.Put(wirePtr)

	sealed := c.sendAEAD.Seal(wireBacking[4:4], c.sendNonce[:], plain, nil)
	binary.BigEndian.PutUint32(wireBacking[0:4], uint32(len(sealed)))
	wire := wireBacking[:4+len(sealed)]

	if _, err := c.w.Write(wire); err != nil {
		return err
	}
	if c.flushFn != nil {
		c.flushFn()
	}
	if len(chunk) > 0 {
		c.bytesSent.Add(int64(len(chunk)))
		if fn := c.trafficHook(); fn != nil {
			fn(int64(len(chunk)), 0)
		}
	}
	return nil
}

// rekeySendLocked отправляет контрольный кадр KeyUpdate (свежий корень следующей
// эпохи, зашифрованный текущим ключом) и переключает отправителя на новый ключ
// с seq=0. Получатель применяет ротацию на границе кадра — без потерь.
// Вызывается под writeMu.
func (c *AEADStreamConn) rekeySendLocked() error {
	root := randomRekeyRoot()
	newAEAD, err := RekeyDeriveKey(root, c.dirSend, c.rekey.epoch+1)
	if err != nil {
		return fmt.Errorf("rekey derive: %w", err)
	}
	plain := make([]byte, 2+RekeyRootSize)
	binary.BigEndian.PutUint16(plain[0:2], RekeyCtrlFrame)
	copy(plain[2:], root)

	binary.LittleEndian.PutUint64(c.sendNonce[4:12], c.sendSeq)
	c.sendSeq++
	sealed := c.sendAEAD.Seal(nil, c.sendNonce[:], plain, nil)

	wire := make([]byte, 4+len(sealed))
	binary.BigEndian.PutUint32(wire[0:4], uint32(len(sealed)))
	copy(wire[4:], sealed)
	if _, err := c.w.Write(wire); err != nil {
		return err
	}
	if c.flushFn != nil {
		c.flushFn()
	}
	c.sendAEAD = newAEAD
	c.sendSeq = 0
	c.rekey.rotate(c.bytesSent.Load(), time.Now())
	AddRekeyEvent()
	return nil
}

// applyRekeyCtrl применяет контрольный кадр KeyUpdate на стороне приёмника
// (под readMu): новый ключ эпохи и seq с нуля — строго на границе кадра.
func (c *AEADStreamConn) applyRekeyCtrl(plain []byte) {
	if len(plain) < 2+RekeyRootSize || binary.BigEndian.Uint16(plain[0:2]) != RekeyCtrlFrame {
		return
	}
	newAEAD, err := RekeyDeriveKey(plain[2:2+RekeyRootSize], c.dirRecv, c.recvEpoch+1)
	if err != nil {
		return
	}
	c.recvEpoch++
	c.recvAEAD = newAEAD
	c.recvSeq = 0
}

func (c *AEADStreamConn) Read(p []byte) (int, error) {
	c.readMu.Lock()
	defer c.readMu.Unlock()

	if len(p) == 0 {
		return 0, nil
	}

	for c.readOffset >= len(c.readBuf) {
		var lenHdr [4]byte
		if _, err := io.ReadFull(c.r, lenHdr[:]); err != nil {
			return 0, err
		}
		frameLen := int(binary.BigEndian.Uint32(lenHdr[:]))
		if frameLen < FrameHdrSize+c.recvAEAD.Overhead() || frameLen > MaxWSFrameReadLimit {
			return 0, errors.New("xhttp frame size out of bounds")
		}
		data := make([]byte, frameLen)
		if _, err := io.ReadFull(c.r, data); err != nil {
			return 0, err
		}
		if c.recvSeq == math.MaxUint64 {
			return 0, errors.New("recv nonce space exhausted")
		}
		binary.LittleEndian.PutUint64(c.recvNonce[4:12], c.recvSeq)
		c.recvSeq++

		plain, err := c.recvAEAD.Open(data[:0], c.recvNonce[:], data, nil)
		if err != nil || len(plain) < FrameHdrSize {
			return 0, errors.New("aead decrypt error")
		}
		// Контрольный кадр KeyUpdate (старший бит заголовка): применяем ротацию
		// и пропускаем без доставки в верхний слой.
		if len(plain) >= 2 && binary.BigEndian.Uint16(plain[0:2])&RekeyCtrlFrame != 0 {
			c.applyRekeyCtrl(plain)
			c.readBuf = plain[:0]
			c.readOffset = 0
			continue
		}
		realLen := int(binary.BigEndian.Uint16(plain[0:2]))
		if FrameHdrSize+realLen > len(plain) {
			return 0, errors.New("corrupted frame length")
		}
		if realLen == 0 {
			c.readBuf = nil
			c.readOffset = 0
			continue
		}
		c.bytesRecv.Add(int64(realLen))
		if fn := c.trafficHook(); fn != nil {
			fn(0, int64(realLen))
		}
		c.readBuf = plain[:FrameHdrSize+realLen]
		c.readOffset = FrameHdrSize
	}

	n := copy(p, c.readBuf[c.readOffset:])
	c.readOffset += n
	if c.readOffset >= len(c.readBuf) {
		c.readBuf = nil
		c.readOffset = 0
	}
	return n, nil
}

func (c *AEADStreamConn) Write(p []byte) (int, error) {
	total := 0
	for len(p) > 0 {
		var chunk []byte
		forcedPad := -1
		if c.dirSend == 0x02 {
			// A server-side bulk write already has enough data for a frame.
			// Avoid splitting a short tail into multiple transport writes.
			chunk = p[:min(len(p), MaxWSChunkSize)]
		} else if len(p) >= MaxWSChunkSize && c.writeCount.Load() >= 12 && mathrand.IntN(4) != 0 {
			// 75% крупных блоков отправляем под полный 16 КБ HTTP/2 DATA + TLS-рекорд
			targetChunk := FullTLSRecordBytes - 32
			if targetChunk > len(p) {
				targetChunk = len(p)
			}
			chunk = p[:targetChunk]
			forcedPad = 0
		} else {
			limit := MinWSChunkSize + mathrand.IntN(MaxWSChunkSize-MinWSChunkSize+1)
			chunk = p
			if len(chunk) > limit {
				chunk = p[:limit]
			}
		}
		if err := c.sendFrame(chunk, forcedPad); err != nil {
			return total, err
		}
		total += len(chunk)
		p = p[len(chunk):]
	}
	return total, nil
}

func (c *AEADStreamConn) Close() error {
	var err error
	c.closeOnce.Do(func() {
		c.closed.Store(true)
		close(c.stopHB)
		if c.closeFn != nil {
			err = c.closeFn()
		}
		if c.r != nil {
			_ = c.r.Close()
		}
	})
	return err
}

func (c *AEADStreamConn) LocalAddr() net.Addr                { return c.localAddr }
func (c *AEADStreamConn) RemoteAddr() net.Addr               { return c.remoteAddr }
func (c *AEADStreamConn) SetDeadline(t time.Time) error      { return nil }
func (c *AEADStreamConn) SetReadDeadline(t time.Time) error  { return nil }
func (c *AEADStreamConn) SetWriteDeadline(t time.Time) error { return nil }

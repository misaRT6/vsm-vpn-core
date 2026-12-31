package proto

import (
	"crypto/cipher"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"math/big"
	mathrand "math/rand/v2"
	"net"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gorilla/websocket"
)

const (
	CmdTCP byte = 0x01
	CmdUDP byte = 0x02

	AddrIPv4   byte = 0x01
	AddrDomain byte = 0x03
	AddrIPv6   byte = 0x04

	MinWSChunkSize      = 4200
	MaxWSChunkSize      = 16300
	FullTLSRecordBytes  = 16384
	FrameHdrSize        = 2
	MaxWSFrameReadLimit = 256 * 1024 // 256 KiB защита от OOM DoS по WebSocket
)

var CopyBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, 128*1024)
		return &b
	},
}

// frameBufPool переиспользует буферы шифрования кадров между всеми активными туннелями,
// чтобы простаивающие сессии не держали ~34 КБ RAM на каждый туннель (экономия ~2 ГБ при 60k юзерах).
var frameBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, FullTLSRecordBytes+512)
		return &b
	},
}

func cryptoRandInt(min, max int) int {
	if max <= min {
		return min
	}
	n, err := rand.Int(rand.Reader, big.NewInt(int64(max-min+1)))
	if err != nil {
		return min
	}
	return min + int(n.Int64())
}

// AEADWSConn оборачивает *websocket.Conn в шифрованный net.Conn с адаптивным padding-ом,
// рандомизацией размеров чанков и нулевыми потерями скорости на больших потоках.
type AEADWSConn struct {
	ws         *websocket.Conn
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

func NewAEADWSConn(ws *websocket.Conn, isClient bool, keys *SessionKeys) *AEADWSConn {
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

	ws.SetReadLimit(MaxWSFrameReadLimit)

	var rngSeed [32]byte
	_, _ = rand.Read(rngSeed[:])

	c := &AEADWSConn{
		ws:       ws,
		sendAEAD: sendA,
		recvAEAD: recvA,
		padRNG:   mathrand.NewChaCha8(rngSeed),
		stopHB:   make(chan struct{}),
		keysV3:   keys.V3,
		dirSend:  sPref, // направление отправителя совпадает с префиксом его nonce
		dirRecv:  rPref,
		rekey:    newRekeyState(),
	}
	c.sendNonce[0] = sPref
	c.recvNonce[0] = rPref

	if tc, ok := ws.UnderlyingConn().(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
	}
	go c.runJitterHeartbeat()
	return c
}

// SetTrafficHook задаёт callback для учёта реального трафика (в байтах) на уровне сессии.
func (c *AEADWSConn) SetTrafficHook(fn func(sent, recv int64)) {
	c.hookMu.Lock()
	c.onTraffic = fn
	c.hookMu.Unlock()
}

func (c *AEADWSConn) trafficHook() func(sent, recv int64) {
	c.hookMu.RLock()
	fn := c.onTraffic
	c.hookMu.RUnlock()
	return fn
}

func (c *AEADWSConn) TrafficStats() (sent, recv int64) {
	return c.bytesSent.Load(), c.bytesRecv.Load()
}

// runJitterHeartbeat шлёт редкие, непредсказуемые по времени и размеру пустые кадры (realLen=0),
// заменяя предсказуемую 15-секундную пилу keepalive.
func (c *AEADWSConn) runJitterHeartbeat() {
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

func (c *AEADWSConn) fastRandInt(min, max int) int {
	if max <= min {
		return min
	}
	return min + int(c.padRNG.Uint64()%uint64(max-min+1))
}

func (c *AEADWSConn) computePadLen(dataLen int, seq uint64) int {
	return computePadLenShared(c.padRNG, c.shaperProf.Load(), dataLen, seq)
}

func (c *AEADWSConn) sendFrame(chunk []byte, forcedPad int) error {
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

	needSeal := plainLen + c.sendAEAD.Overhead()
	sealPtr := frameBufPool.Get().(*[]byte)
	sealBacking := *sealPtr
	if cap(sealBacking) < needSeal {
		sealBacking = make([]byte, needSeal)
		*sealPtr = sealBacking
	}
	defer frameBufPool.Put(sealPtr)

	sealed := c.sendAEAD.Seal(sealBacking[:0], c.sendNonce[:], plain, nil)
	if err := c.ws.WriteMessage(websocket.BinaryMessage, sealed); err != nil {
		return err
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
func (c *AEADWSConn) rekeySendLocked() error {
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
	if err := c.ws.WriteMessage(websocket.BinaryMessage, sealed); err != nil {
		return err
	}
	c.sendAEAD = newAEAD
	c.sendSeq = 0
	c.rekey.rotate(c.bytesSent.Load(), time.Now())
	AddRekeyEvent()
	return nil
}

// applyRekeyCtrl применяет контрольный кадр KeyUpdate на стороне приёмника
// (под readMu): новый ключ эпохи и seq с нуля — строго на границе кадра.
func (c *AEADWSConn) applyRekeyCtrl(plain []byte) {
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

func (c *AEADWSConn) Read(p []byte) (int, error) {
	c.readMu.Lock()
	defer c.readMu.Unlock()

	if len(p) == 0 {
		return 0, nil
	}

	for c.readOffset >= len(c.readBuf) {
		msgType, data, err := c.ws.ReadMessage()
		if err != nil {
			return 0, err
		}
		if msgType != websocket.BinaryMessage {
			continue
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
		if binary.BigEndian.Uint16(plain[0:2])&RekeyCtrlFrame != 0 {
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
			// Холостой jitter-кадр: пропускаем без пробуждения верхнего слоя
			c.readBuf = plain[:0]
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

func (c *AEADWSConn) Write(p []byte) (int, error) {
	total := 0
	for len(p) > 0 {
		var chunk []byte
		forcedPad := -1
		if c.dirSend == 0x02 {
			// A server-side bulk write already has enough data for a frame.
			// Avoid splitting a short tail into multiple transport writes.
			chunk = p[:min(len(p), MaxWSChunkSize)]
		} else if len(p) >= MaxWSChunkSize && c.writeCount.Load() >= 12 && mathrand.IntN(4) != 0 {
			// 75% крупных блоков отправляем полным 16 384 B TLS-рекордом (профиль реального HTTPS/HLS видеопотока)
			// С учётом заголовка WS-фрейма (8 B), FrameHdr (2 B) и AEAD Overhead (16 B) -> ровно 16 384 B TLS AppData
			targetChunk := FullTLSRecordBytes - 26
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

func (c *AEADWSConn) Close() error {
	var err error
	c.closeOnce.Do(func() {
		c.closed.Store(true)
		close(c.stopHB)
		err = c.ws.Close()
	})
	return err
}

func (c *AEADWSConn) LocalAddr() net.Addr                { return c.ws.LocalAddr() }
func (c *AEADWSConn) RemoteAddr() net.Addr               { return c.ws.RemoteAddr() }
func (c *AEADWSConn) SetDeadline(t time.Time) error      { return c.ws.UnderlyingConn().SetDeadline(t) }
func (c *AEADWSConn) SetReadDeadline(t time.Time) error  { return c.ws.SetReadDeadline(t) }
func (c *AEADWSConn) SetWriteDeadline(t time.Time) error { return c.ws.SetWriteDeadline(t) }

// WriteStreamHeader кодирует [1B cmd][1B addrType][addr][2B port] в начале yamux-потока.
func WriteStreamHeader(w io.Writer, cmd byte, host string, port uint16) error {
	var hdr []byte
	if ip := net.ParseIP(host); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			hdr = make([]byte, 1+1+4+2)
			hdr[0] = cmd
			hdr[1] = AddrIPv4
			copy(hdr[2:6], ip4)
			binary.BigEndian.PutUint16(hdr[6:8], port)
		} else {
			ip16 := ip.To16()
			hdr = make([]byte, 1+1+16+2)
			hdr[0] = cmd
			hdr[1] = AddrIPv6
			copy(hdr[2:18], ip16)
			binary.BigEndian.PutUint16(hdr[18:20], port)
		}
	} else {
		if len(host) == 0 || len(host) > 255 {
			return errors.New("invalid domain length")
		}
		hdr = make([]byte, 1+1+1+len(host)+2)
		hdr[0] = cmd
		hdr[1] = AddrDomain
		hdr[2] = byte(len(host))
		copy(hdr[3:3+len(host)], host)
		binary.BigEndian.PutUint16(hdr[3+len(host):], port)
	}
	_, err := w.Write(hdr)
	return err
}

func ReadStreamHeader(r io.Reader) (cmd byte, host string, port uint16, err error) {
	var head [2]byte
	if _, err = io.ReadFull(r, head[:]); err != nil {
		return 0, "", 0, err
	}
	cmd = head[0]
	atyp := head[1]

	switch atyp {
	case AddrIPv4:
		var buf [6]byte
		if _, err = io.ReadFull(r, buf[:]); err != nil {
			return 0, "", 0, err
		}
		host = net.IP(buf[0:4]).String()
		port = binary.BigEndian.Uint16(buf[4:6])
	case AddrIPv6:
		var buf [18]byte
		if _, err = io.ReadFull(r, buf[:]); err != nil {
			return 0, "", 0, err
		}
		host = net.IP(buf[0:16]).String()
		port = binary.BigEndian.Uint16(buf[16:18])
	case AddrDomain:
		var l [1]byte
		if _, err = io.ReadFull(r, l[:]); err != nil {
			return 0, "", 0, err
		}
		dlen := int(l[0])
		if dlen == 0 {
			return 0, "", 0, errors.New("empty domain")
		}
		buf := make([]byte, dlen+2)
		if _, err = io.ReadFull(r, buf); err != nil {
			return 0, "", 0, err
		}
		host = string(buf[:dlen])
		port = binary.BigEndian.Uint16(buf[dlen : dlen+2])
	default:
		return 0, "", 0, fmt.Errorf("unknown atyp %d", atyp)
	}
	return cmd, host, port, nil
}

func JoinHostPort(host string, port uint16) string {
	return net.JoinHostPort(host, strconv.Itoa(int(port)))
}

func RelayBiDi(a, b io.ReadWriteCloser) {
	errCh := make(chan error, 2)
	copyOne := func(dst, src io.ReadWriteCloser) {
		bufPtr := CopyBufPool.Get().(*[]byte)
		defer CopyBufPool.Put(bufPtr)
		_, err := io.CopyBuffer(dst, src, *bufPtr)
		if cw, ok := dst.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
		errCh <- err
	}
	go copyOne(a, b)
	go copyOne(b, a)
	<-errCh
	_ = a.Close()
	_ = b.Close()
	<-errCh
}

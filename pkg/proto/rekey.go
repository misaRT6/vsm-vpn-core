package proto

// In-Session Forward Secrecy Ratchet — прозрачная ротация AEAD-ключей C2S/S2C
// внутри живой сессии, без разрыва yamux/TCP-потоков и без потери байтов.
//
// Два механизма, общий ключевой вывод:
//
//  1. WS и XHTTP stream-one (строго упорядоченные байтовые потоки):
//     контрольный кадр KeyUpdate внутри шифрованного канала. Старший бит
//     2-байтового заголовка кадра (0x8000) помечает контрольный кадр — реальные
//     длины ≤ 16300, бит свободен; сам кадр зашифрован текущим ключом, поэтому
//     на проводе не отличим от данных. Кадр несёт свежий 32-байтный корень;
//     новый ключ = HKDF-SHA256(корень, salt="vsm-v3-rekey", info=направление||эпоха).
//     После кадра отправитель начинает шифровать новым ключом с seq=0,
//     получатель переключается на границе кадра — ноль потерь.
//
//  2. XHTTP packet-up (независимые POST/GET, приходят не по порядку):
//     детерминированная эпоха из seq — epoch = seq / PacketRekeyEpochChunks,
//     эпоха кодируется в байтах nonce [1:3] (у классических v2-клиентов там
//     нули — полная совместимость). Ключ эпохи выводится из корня сессии,
//     обе стороны вычисляют его локально для любого seq — out-of-order безопасен.
//     Активируется только для v3-сессий (флаг в шифрованном plaintext handshake).
//
// Ротация инициируется стороной-отправителем по байтам (128–256 МБ, случайный
// джиттер на конн) или времени (15–25 минут). Триггер для packet-up —
// детерминированные границы эпох по seq.

import (
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"io"
	mathrand "math/rand/v2"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/hkdf"
)

const (
	// rekeySalt — доменное отделение вывода ключей эпох.
	rekeySalt = "vsm-v3-rekey"

	// RekeyCtrlFrame — маркер контрольного кадра KeyUpdate в 2-байтовом
	// заголовке кадра WS/stream-one (старший бит).
	RekeyCtrlFrame uint16 = 0x8000

	// RekeyRootSize — длина свежего корневого материала в контрольном кадре.
	RekeyRootSize = 32

	// DefaultRekeyEpochChunks — размер эпохи packet-up в seq-чанках.
	// Чанки 32–256 КБ (в среднем ~144 КБ) => эпоха ~100–260 МБ в зависимости
	// от профиля чанков. Фиксировано для детерминизма на обеих сторонах.
	DefaultRekeyEpochChunks = uint64(1024)

	// Направления для вывода ключей эпох (совпадают с префиксами nonce C2S/S2C).
	RekeyDirC2S byte = 0x01
	RekeyDirS2C byte = 0x02
)

// PacketRekeyEpochChunks — текущий размер эпохи packet-up (переопределяется в тестах).
var PacketRekeyEpochChunks = DefaultRekeyEpochChunks

// PacketEpochOfSeq — детерминированная эпоха ключей packet-up для seq.
func PacketEpochOfSeq(seq uint64) uint16 {
	k := atomic.LoadUint64(&PacketRekeyEpochChunks)
	if k == 0 {
		k = DefaultRekeyEpochChunks
	}
	return uint16(seq / k)
}

// PacketNonceEpoch строит AEAD-nonce с явной эпохой: [prefix][2B BE epoch][1B 0][8B LE seq].
func PacketNonceEpoch(prefix byte, epoch uint16, seq uint64) [NonceSize]byte {
	var n [NonceSize]byte
	n[0] = prefix
	binary.BigEndian.PutUint16(n[1:3], epoch)
	binary.LittleEndian.PutUint64(n[4:12], seq)
	return n
}

// RekeyDeriveKey выводит ключ эпохи из корневого материала.
// dirByte — доменное разделение направлений (префиксы nonce C2S/S2C).
func RekeyDeriveKey(root []byte, dirByte byte, epoch uint32) (cipher.AEAD, error) {
	var info [5]byte
	info[0] = dirByte
	binary.BigEndian.PutUint32(info[1:], epoch)
	r := hkdf.New(sha256.New, root, []byte(rekeySalt), info[:])
	key := make([]byte, 32)
	if _, err := io.ReadFull(r, key); err != nil {
		return nil, err
	}
	return chacha20poly1305.New(key)
}

// rotatingAEAD — cipher.AEAD, читающий эпоху из байт nonce [1:3] и выбирающий
// подключ эпохи (эпоха 0 = базовый ключ, совместимость с v2). Потокобезопасен:
// Seal/Open зовутся из разных горутин (параллельные packet-up POST).
type rotatingAEAD struct {
	base    cipher.AEAD
	root    []byte
	dirByte byte

	mu        sync.Mutex
	cache     map[uint16]cipher.AEAD
	maxCached uint16
}

// newRotatingAEAD строит ротируемую обёртку. dirByte — доменное разделение
// направлений при выводе ключей эпох.
func newRotatingAEAD(base cipher.AEAD, root []byte, dirByte byte) cipher.AEAD {
	return &rotatingAEAD{
		base:    base,
		root:    append([]byte(nil), root...),
		dirByte: dirByte,
		cache:   make(map[uint16]cipher.AEAD, 4),
	}
}

func (r *rotatingAEAD) epochAEAD(epoch uint16) cipher.AEAD {
	if epoch == 0 {
		return r.base
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if aead, ok := r.cache[epoch]; ok {
		return aead
	}
	aead, err := RekeyDeriveKey(r.root, r.dirByte, uint32(epoch))
	if err != nil {
		// Криптографический вывод не может упасть на валидном root —
		// деградируем к базовому ключу, не паникуя на трафик-пути.
		return r.base
	}
	// Компактный скользящий кэш последних эпох (out-of-order окно packet-up).
	if epoch > r.maxCached {
		r.maxCached = epoch
	}
	for e := range r.cache {
		if r.maxCached-e > 3 {
			delete(r.cache, e)
		}
	}
	r.cache[epoch] = aead
	return aead
}

func (r *rotatingAEAD) Seal(dst, nonce, plaintext, additionalData []byte) []byte {
	epoch := uint16(0)
	if len(nonce) >= 3 {
		epoch = binary.BigEndian.Uint16(nonce[1:3])
	}
	return r.epochAEAD(epoch).Seal(dst, nonce, plaintext, additionalData)
}

func (r *rotatingAEAD) Open(dst, nonce, ciphertext, additionalData []byte) ([]byte, error) {
	epoch := uint16(0)
	if len(nonce) >= 3 {
		epoch = binary.BigEndian.Uint16(nonce[1:3])
	}
	return r.epochAEAD(epoch).Open(dst, nonce, ciphertext, additionalData)
}

func (r *rotatingAEAD) NonceSize() int { return r.base.NonceSize() }
func (r *rotatingAEAD) Overhead() int  { return r.base.Overhead() }

// rekeyPolicy — пороги ротации отправителя (случайный джиттер на конн).
type rekeyPolicy struct {
	bytes  int64         // байт полезной нагрузки на эпоху
	period time.Duration // максимальная длительность эпохи
}

// newRekeyPolicy — случайные пороги: 128–256 МБ и 15–25 минут.
func newRekeyPolicy() rekeyPolicy {
	return rekeyPolicy{
		bytes:  (128 + int64(mathrand.IntN(129))) << 20,
		period: time.Duration(15+mathrand.IntN(11)) * time.Minute,
	}
}

// rekeyState — счётчики эпохи отправителя для sendFrame-пути WS/stream-one.
type rekeyState struct {
	policy     rekeyPolicy
	epochStart time.Time
	lastBytes  int64
	epoch      uint32
}

func newRekeyState() rekeyState {
	if p := rekeyDefaultOverride.Load(); p != nil {
		return rekeyState{policy: *p, epochStart: time.Now()}
	}
	return rekeyState{policy: newRekeyPolicy(), epochStart: time.Now()}
}

// rekeyDefaultOverride — переопределение порогов ВСЕХ новых коннов
// (тесты: принудительные циклы re-key на обеих сторонах).
var rekeyDefaultOverride atomic.Pointer[rekeyPolicy]

// rekeyEvents — глобальный счётчик выполненных ротаций KeyUpdate (сторона
// отправителя, оба транспорта WS/stream-one). Экспонируется в vsm_rekeys_total.
var rekeyEvents atomic.Int64

// AddRekeyEvent фиксирует одну ротацию ключей (вызывается на пути rekeySendLocked).
func AddRekeyEvent() { rekeyEvents.Add(1) }

// RekeyEventsTotal — суммарное число ротаций ключей с момента старта процесса.
func RekeyEventsTotal() int64 { return rekeyEvents.Load() }

// SetDefaultRekeyLimitsForTest задаёт глобальные пороги ротации для новых коннов.
// Только для тестов: сбрасывается передачей нулевых значений.
func SetDefaultRekeyLimitsForTest(maxBytes int64, period time.Duration) {
	if maxBytes <= 0 || period <= 0 {
		rekeyDefaultOverride.Store(nil)
		return
	}
	rekeyDefaultOverride.Store(&rekeyPolicy{bytes: maxBytes, period: period})
}

// due сообщает, что пора ротировать ключ отправителя.
func (s *rekeyState) due(sentBytes int64, now time.Time) bool {
	return sentBytes-s.lastBytes >= s.policy.bytes || now.Sub(s.epochStart) >= s.policy.period
}

// rotate учитывает ротацию: сбрасывает счётчики и инкрементирует эпоху.
func (s *rekeyState) rotate(sentBytes int64, now time.Time) {
	s.lastBytes = sentBytes
	s.epochStart = now
	s.epoch++
}

// SetRekeyLimitsForTest переопределяет пороги ротации на конкретном конне.
// Экспортировано для тестов и тонкой настройки.
func (c *AEADWSConn) SetRekeyLimitsForTest(maxBytes int64, period time.Duration) {
	c.rekey.policy = rekeyPolicy{bytes: maxBytes, period: period}
}

// RekeyEpochForTest — текущая эпоха ротации (только для тестов).
func (c *AEADWSConn) RekeyEpochForTest() uint32 { return c.rekey.epoch }

// RekeyEpochForTest — текущая эпоха ротации (только для тестов).
func (c *AEADStreamConn) RekeyEpochForTest() uint32 { return c.rekey.epoch }

func (c *AEADStreamConn) SetRekeyLimitsForTest(maxBytes int64, period time.Duration) {
	c.rekey.policy = rekeyPolicy{bytes: maxBytes, period: period}
}

// randomRekeyRoot — свежий корень для следующей эпохи.
func randomRekeyRoot() []byte {
	var root [RekeyRootSize]byte
	_, _ = rand.Read(root[:])
	return root[:]
}

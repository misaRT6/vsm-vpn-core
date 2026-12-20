package proto

import (
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"sync"
	"time"

	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/hkdf"
)

const (
	MaxClockSkewSec = 300 // ±5 минут окно с учётом serverTime
	NonceSize       = 12
	EphPubSize      = 32
	UserTagSize     = 8
	MaxNonceEntries = 65536
)

var (
	ErrInvalidPacket = errors.New("invalid handshake packet")
	ErrAuthFailed    = errors.New("authentication failed")
	ErrReplay        = errors.New("replay detected")
	ErrClockSkew     = errors.New("timestamp out of window")
	ErrUserDisabled  = errors.New("user disabled")
	ErrUserExpired   = errors.New("user expired")
)

type UserKey struct {
	Name              string
	ID                [8]byte
	PSK               [32]byte
	Enabled           bool
	TrafficLimitBytes int64
	ExpiresAt         int64 // Unix seconds, 0 = never
	MaxSessions       int   // 0 = unlimited
	Note              string
	SubToken          string
}

type UserRegistry struct {
	mu    sync.RWMutex
	users []*UserKey
}

func buildUserKeys(configs []UserConfig) ([]*UserKey, error) {
	seen := make(map[string]struct{}, len(configs))
	seenID := make(map[[8]byte]string, len(configs))
	users := make([]*UserKey, 0, len(configs))
	for _, u := range configs {
		if u.Name == "" {
			return nil, errors.New("user name cannot be empty")
		}
		if _, dup := seen[u.Name]; dup {
			return nil, fmt.Errorf("duplicate user name %q", u.Name)
		}
		seen[u.Name] = struct{}{}

		pskBytes, err := hex.DecodeString(u.PSKHex)
		if err != nil || len(pskBytes) != 32 {
			return nil, fmt.Errorf("invalid psk for user %q: expected 64 hex chars", u.Name)
		}
		enabled := true
		if u.Enabled != nil {
			enabled = *u.Enabled
		}
		uk := &UserKey{
			Name:              u.Name,
			Enabled:           enabled,
			TrafficLimitBytes: u.TrafficLimitBytes,
			ExpiresAt:         u.ExpiresAt,
			MaxSessions:       u.MaxSessions,
			Note:              u.Note,
			SubToken:          u.SubToken,
		}
		copy(uk.PSK[:], pskBytes)
		sum := sha256.Sum256(uk.PSK[:])
		copy(uk.ID[:], sum[:8])
		if prev, dupID := seenID[uk.ID]; dupID {
			return nil, fmt.Errorf("duplicate psk/id between users %q and %q", prev, u.Name)
		}
		seenID[uk.ID] = u.Name
		users = append(users, uk)
	}
	return users, nil
}

func NewUserRegistry(configs []UserConfig) (*UserRegistry, error) {
	users, err := buildUserKeys(configs)
	if err != nil {
		return nil, err
	}
	if len(users) == 0 {
		return nil, errors.New("no users configured")
	}
	return &UserRegistry{users: users}, nil
}

// NewDynamicUserRegistry позволяет стартовать панель даже при пустом списке пользователей.
func NewDynamicUserRegistry(configs []UserConfig) (*UserRegistry, error) {
	users, err := buildUserKeys(configs)
	if err != nil {
		return nil, err
	}
	return &UserRegistry{users: users}, nil
}

// Replace атомарно обновляет список пользователей без перезапуска сервера (hot-reload).
func (r *UserRegistry) Replace(configs []UserConfig) error {
	users, err := buildUserKeys(configs)
	if err != nil {
		return err
	}
	r.mu.Lock()
	r.users = users
	r.mu.Unlock()
	return nil
}

func (r *UserRegistry) Snapshot() []*UserKey {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]*UserKey, len(r.users))
	copy(out, r.users)
	return out
}

func (r *UserRegistry) Get(name string) (*UserKey, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	for _, u := range r.users {
		if u.Name == name {
			cp := *u
			return &cp, true
		}
	}
	return nil, false
}

type UserConfig struct {
	Name              string `json:"name"`
	PSKHex            string `json:"psk"`
	Enabled           *bool  `json:"enabled,omitempty"`
	TrafficLimitBytes int64  `json:"traffic_limit_bytes,omitempty"`
	TrafficUsedBytes  int64  `json:"traffic_used_bytes,omitempty"`
	ExpiresAt         int64  `json:"expires_at,omitempty"`
	MaxSessions       int    `json:"max_sessions,omitempty"`
	Note              string `json:"note,omitempty"`
	SubToken          string `json:"sub_token,omitempty"`
}

func BoolPtr(v bool) *bool { return &v }

// NonceCache защищает от replay-атак за O(1) с жёстким кольцевым лимитом памяти (защита от OOM и CPU DoS).
type NonceCache struct {
	mu           sync.Mutex
	entries      map[[NonceSize]byte]int64
	ring         [][NonceSize]byte
	head         int
	lastPruneSec int64
}

func NewNonceCache() *NonceCache {
	return &NonceCache{
		entries: make(map[[NonceSize]byte]int64, 1024),
	}
}

func (c *NonceCache) CheckAndAdd(nonce [NonceSize]byte, nowSec int64) bool {
	c.mu.Lock()
	defer c.mu.Unlock()

	if _, exists := c.entries[nonce]; exists {
		return false
	}

	// Редкая очистка просроченных записей (не чаще раза в 30с), чтобы не было O(N^2) CPU DoS.
	if len(c.entries) >= 8192 && nowSec-c.lastPruneSec >= 30 {
		c.lastPruneSec = nowSec
		cutoff := nowSec - MaxClockSkewSec - 60
		for k, ts := range c.entries {
			if ts < cutoff {
				delete(c.entries, k)
			}
		}
	}

	// O(1) кольцевое вытеснение при достижении жёсткого потолка MaxNonceEntries.
	if len(c.ring) < MaxNonceEntries {
		c.ring = append(c.ring, nonce)
	} else {
		old := c.ring[c.head]
		delete(c.entries, old)
		c.ring[c.head] = nonce
		c.head = (c.head + 1) % MaxNonceEntries
	}
	c.entries[nonce] = nowSec
	return true
}

func (c *NonceCache) Size() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.entries)
}

func GenerateX25519Keypair() (privHex, pubHex string, err error) {
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return "", "", err
	}
	return hex.EncodeToString(priv.Bytes()), hex.EncodeToString(priv.PublicKey().Bytes()), nil
}

func GenerateUserPSKHex() (string, error) {
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}

func ParseX25519Priv(hexStr string) (*ecdh.PrivateKey, error) {
	raw, err := hex.DecodeString(hexStr)
	if err != nil {
		return nil, err
	}
	return ecdh.X25519().NewPrivateKey(raw)
}

func ParseX25519Pub(hexStr string) (*ecdh.PublicKey, error) {
	raw, err := hex.DecodeString(hexStr)
	if err != nil {
		return nil, err
	}
	return ecdh.X25519().NewPublicKey(raw)
}

func ParseUserPSK(hexStr string) ([32]byte, [8]byte, error) {
	var psk [32]byte
	var id [8]byte
	raw, err := hex.DecodeString(hexStr)
	if err != nil || len(raw) != 32 {
		return psk, id, errors.New("expected 64-char hex psk")
	}
	copy(psk[:], raw)
	sum := sha256.Sum256(psk[:])
	copy(id[:], sum[:8])
	return psk, id, nil
}

func computePerSessionUserTag(ephPub []byte, userID [8]byte) [UserTagSize]byte {
	mac := hmac.New(sha256.New, ephPub)
	mac.Write(userID[:])
	sum := mac.Sum(nil)
	var out [UserTagSize]byte
	copy(out[:], sum[:UserTagSize])
	return out
}

func deriveKeys(shared, psk, ephPub, nonce []byte) (hsKey, c2sKey, s2cKey []byte, err error) {
	salt := make([]byte, 0, len(psk)+len(nonce))
	salt = append(salt, psk...)
	salt = append(salt, nonce...)

	r := hkdf.New(sha256.New, shared, salt, append([]byte("vsm-v2-session:"), ephPub...))
	buf := make([]byte, 96)
	if _, err := io.ReadFull(r, buf); err != nil {
		return nil, nil, nil, err
	}
	return buf[0:32], buf[32:64], buf[64:96], nil
}

type SessionKeys struct {
	UserName string
	C2S      cipher.AEAD
	S2C      cipher.AEAD
}

// BuildClientHandshake формирует скрытый X25519 + ChaCha20Poly1305 пакет без открытых magic-байтов.
func BuildClientHandshake(serverPub *ecdh.PublicKey, psk [32]byte, userID [8]byte, serverTimeMs int64) (packet []byte, c2sKey, s2cKey, hsKey []byte, nonce [NonceSize]byte, err error) {
	ephPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, nil, nil, nonce, err
	}
	shared, err := ephPriv.ECDH(serverPub)
	if err != nil {
		return nil, nil, nil, nil, nonce, err
	}
	if _, err := rand.Read(nonce[:]); err != nil {
		return nil, nil, nil, nil, nonce, err
	}

	ephPub := ephPriv.PublicKey().Bytes()
	userTag := computePerSessionUserTag(ephPub, userID)
	hsKey, c2sKey, s2cKey, err = deriveKeys(shared, psk[:], ephPub, nonce[:])
	if err != nil {
		return nil, nil, nil, nil, nonce, err
	}

	aead, err := chacha20poly1305.New(hsKey)
	if err != nil {
		return nil, nil, nil, nil, nonce, err
	}

	tsSec := serverTimeMs / 1000
	if tsSec <= 0 {
		tsSec = time.Now().Unix()
	}

	var padRand [2]byte
	_, _ = rand.Read(padRand[:])
	padLen := 16 + int(binary.BigEndian.Uint16(padRand[:])%497) // 16..512 байт случайного паддинга

	plain := make([]byte, 9+padLen)
	binary.BigEndian.PutUint64(plain[0:8], uint64(tsSec))
	plain[8] = byte(padLen & 0xff)
	_, _ = rand.Read(plain[9:])

	aad := make([]byte, EphPubSize+UserTagSize)
	copy(aad[0:EphPubSize], ephPub)
	copy(aad[EphPubSize:], userTag[:])

	ct := aead.Seal(nil, nonce[:], plain, aad)

	packet = make([]byte, 0, EphPubSize+UserTagSize+NonceSize+len(ct))
	packet = append(packet, ephPub...)
	packet = append(packet, userTag[:]...)
	packet = append(packet, nonce[:]...)
	packet = append(packet, ct...)
	return packet, c2sKey, s2cKey, hsKey, nonce, nil
}

// VerifyClientHandshake проверяет первый бинарный пакет и возвращает сессионные AEAD и Ack-пакет.
func VerifyClientHandshake(packet []byte, serverPriv *ecdh.PrivateKey, reg *UserRegistry, replay *NonceCache) (*SessionKeys, []byte, error) {
	minLen := EphPubSize + UserTagSize + NonceSize + chacha20poly1305.Overhead + 9
	if len(packet) < minLen || len(packet) > 1024 {
		return nil, nil, ErrInvalidPacket
	}

	ephPubBytes := packet[:EphPubSize]
	userTag := packet[EphPubSize : EphPubSize+UserTagSize]
	var nonce [NonceSize]byte
	copy(nonce[:], packet[EphPubSize+UserTagSize:EphPubSize+UserTagSize+NonceSize])
	ct := packet[EphPubSize+UserTagSize+NonceSize:]

	users := reg.Snapshot()
	var matchedUser *UserKey
	// Полный проход без раннего break устраняет timing-утечку позиции пользователя в реестре.
	for _, u := range users {
		expectedTag := computePerSessionUserTag(ephPubBytes, u.ID)
		if hmac.Equal(userTag, expectedTag[:]) {
			matchedUser = u
		}
	}
	if matchedUser == nil {
		return nil, nil, ErrAuthFailed
	}

	ephPub, err := ecdh.X25519().NewPublicKey(ephPubBytes)
	if err != nil {
		return nil, nil, ErrInvalidPacket
	}
	shared, err := serverPriv.ECDH(ephPub)
	if err != nil {
		return nil, nil, ErrAuthFailed
	}

	hsKey, c2sKey, s2cKey, err := deriveKeys(shared, matchedUser.PSK[:], ephPubBytes, nonce[:])
	if err != nil {
		return nil, nil, ErrAuthFailed
	}

	hsAEAD, err := chacha20poly1305.New(hsKey)
	if err != nil {
		return nil, nil, ErrAuthFailed
	}

	aad := packet[:EphPubSize+UserTagSize]
	plain, err := hsAEAD.Open(nil, nonce[:], ct, aad)
	if err != nil || len(plain) < 9 {
		return nil, nil, ErrAuthFailed
	}

	tsSec := int64(binary.BigEndian.Uint64(plain[0:8]))
	nowSec := time.Now().Unix()
	diff := nowSec - tsSec
	if diff < 0 {
		diff = -diff
	}
	if diff > MaxClockSkewSec {
		return nil, nil, ErrClockSkew
	}

	if !replay.CheckAndAdd(nonce, nowSec) {
		return nil, nil, ErrReplay
	}
	if !matchedUser.Enabled {
		return nil, nil, ErrUserDisabled
	}
	if matchedUser.ExpiresAt > 0 && nowSec > matchedUser.ExpiresAt {
		return nil, nil, ErrUserExpired
	}

	c2sAEAD, err := chacha20poly1305.New(c2sKey)
	if err != nil {
		return nil, nil, err
	}
	s2cAEAD, err := chacha20poly1305.New(s2cKey)
	if err != nil {
		return nil, nil, err
	}

	// Формируем Ack: инвертируем первый байт nonce как ackNonce и шифруем случайный блок + serverTime
	var ackNonce [NonceSize]byte
	copy(ackNonce[:], nonce[:])
	ackNonce[0] ^= 0xff

	var padLenB [2]byte
	_, _ = rand.Read(padLenB[:])
	ackPadLen := 16 + int(binary.BigEndian.Uint16(padLenB[:])%497) // 16..512 байт случайного паддинга
	ackPlain := make([]byte, 8+ackPadLen)
	binary.BigEndian.PutUint64(ackPlain[0:8], uint64(nowSec))
	_, _ = rand.Read(ackPlain[8:])
	ackPacket := hsAEAD.Seal(nil, ackNonce[:], ackPlain, ephPubBytes)

	return &SessionKeys{
		UserName: matchedUser.Name,
		C2S:      c2sAEAD,
		S2C:      s2cAEAD,
	}, ackPacket, nil
}

func OpenServerAck(ackPacket, hsKey, c2sKey, s2cKey, ephPubBytes []byte, reqNonce [NonceSize]byte) (*SessionKeys, error) {
	hsAEAD, err := chacha20poly1305.New(hsKey)
	if err != nil {
		return nil, err
	}
	var ackNonce [NonceSize]byte
	copy(ackNonce[:], reqNonce[:])
	ackNonce[0] ^= 0xff

	plain, err := hsAEAD.Open(nil, ackNonce[:], ackPacket, ephPubBytes)
	if err != nil || len(plain) < 8 {
		return nil, ErrAuthFailed
	}

	c2sAEAD, err := chacha20poly1305.New(c2sKey)
	if err != nil {
		return nil, err
	}
	s2cAEAD, err := chacha20poly1305.New(s2cKey)
	if err != nil {
		return nil, err
	}
	return &SessionKeys{
		C2S: c2sAEAD,
		S2C: s2cAEAD,
	}, nil
}

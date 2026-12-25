package proto

import (
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hmac"
	"crypto/mlkem"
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
	MaxNonceEntries = 262144 // 256K записей (~10 MB RAM) — выдерживает массовый реконнект 60k+ юзеров
	nonceShardCount = 32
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
	mu     sync.RWMutex
	byID   map[[8]byte]*UserKey
	byName map[string]*UserKey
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
	byID, byName, err := buildUserIndex(configs)
	if err != nil {
		return nil, err
	}
	if len(byName) == 0 {
		return nil, errors.New("no users configured")
	}
	return &UserRegistry{byID: byID, byName: byName}, nil
}

// NewDynamicUserRegistry позволяет стартовать панель даже при пустом списке пользователей.
func NewDynamicUserRegistry(configs []UserConfig) (*UserRegistry, error) {
	byID, byName, err := buildUserIndex(configs)
	if err != nil {
		return nil, err
	}
	return &UserRegistry{byID: byID, byName: byName}, nil
}

// buildUserIndex строит O(1)-индексы реестра из конфигов.
func buildUserIndex(configs []UserConfig) (map[[8]byte]*UserKey, map[string]*UserKey, error) {
	users, err := buildUserKeys(configs)
	if err != nil {
		return nil, nil, err
	}
	byID, byName := buildUserKeyIndex(users)
	return byID, byName, nil
}

func buildUserKeyIndex(users []*UserKey) (map[[8]byte]*UserKey, map[string]*UserKey) {
	byID := make(map[[8]byte]*UserKey, len(users))
	byName := make(map[string]*UserKey, len(users))
	for _, u := range users {
		byID[u.ID] = u
		byName[u.Name] = u
	}
	return byID, byName
}

// Replace атомарно обновляет список пользователей и O(1) индексы без перезапуска сервера (hot-reload).
func (r *UserRegistry) Replace(configs []UserConfig) error {
	byID, byName, err := buildUserIndex(configs)
	if err != nil {
		return err
	}
	r.mu.Lock()
	r.byID = byID
	r.byName = byName
	r.mu.Unlock()
	return nil
}

// Upsert атомарно добавляет или обновляет одного пользователя за O(1)
// (WAL-путь панели на 60k+ юзеров: без пересборки всего реестра).
func (r *UserRegistry) Upsert(config UserConfig) error {
	keys, err := buildUserKeys([]UserConfig{config})
	if err != nil {
		return err
	}
	uk := keys[0]
	r.mu.Lock()
	defer r.mu.Unlock()
	if prev, ok := r.byName[config.Name]; ok {
		// Пользователь мог сменить PSK — старый ID-индекс подлежит замене.
		if prevID := prev.ID; prev.ID != uk.ID {
			delete(r.byID, prevID)
		}
	}
	if other, dup := r.byID[uk.ID]; dup && other.Name != uk.Name {
		return fmt.Errorf("duplicate psk/id between users %q and %q", other.Name, uk.Name)
	}
	r.byID[uk.ID] = uk
	r.byName[uk.Name] = uk
	return nil
}

// Delete атомарно удаляет пользователя за O(1).
func (r *UserRegistry) Delete(name string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	uk, ok := r.byName[name]
	if !ok {
		return false
	}
	delete(r.byName, name)
	delete(r.byID, uk.ID)
	return true
}

func (r *UserRegistry) Snapshot() []*UserKey {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]*UserKey, 0, len(r.byName))
	for _, u := range r.byName {
		out = append(out, u)
	}
	return out
}

// LookupByID возвращает пользователя по 8-байтовому ID за O(1).
func (r *UserRegistry) LookupByID(id [8]byte) (*UserKey, bool) {
	r.mu.RLock()
	u, ok := r.byID[id]
	r.mu.RUnlock()
	if !ok {
		return nil, false
	}
	return u, true
}

func (r *UserRegistry) Get(name string) (*UserKey, bool) {
	r.mu.RLock()
	u, ok := r.byName[name]
	r.mu.RUnlock()
	if !ok {
		return nil, false
	}
	cp := *u
	return &cp, true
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

type nonceShard struct {
	mu           sync.Mutex
	entries      map[[NonceSize]byte]int64
	ring         [][NonceSize]byte
	head         int
	lastPruneSec int64
}

// NonceCache защищает от replay-атак за O(1) с 32-шардовым разбиением (без lock contention на 8–32 ядрах)
// и жёстким кольцевым лимитом MaxNonceEntries (защита от OOM и CPU DoS).
type NonceCache struct {
	shards [nonceShardCount]nonceShard
}

func NewNonceCache() *NonceCache {
	c := &NonceCache{}
	for i := range c.shards {
		c.shards[i].entries = make(map[[NonceSize]byte]int64, 128)
	}
	return c
}

func (c *NonceCache) CheckAndAdd(nonce [NonceSize]byte, nowSec int64) bool {
	const maxPerShard = MaxNonceEntries / nonceShardCount
	sh := &c.shards[nonce[0]&(nonceShardCount-1)]

	sh.mu.Lock()
	defer sh.mu.Unlock()

	if _, exists := sh.entries[nonce]; exists {
		return false
	}

	// Редкая очистка просроченных записей (не чаще раза в 30с на шард), чтобы не было O(N^2) CPU DoS.
	if len(sh.entries) >= maxPerShard/2 && nowSec-sh.lastPruneSec >= 30 {
		sh.lastPruneSec = nowSec
		cutoff := nowSec - MaxClockSkewSec - 60
		for k, ts := range sh.entries {
			if ts < cutoff {
				delete(sh.entries, k)
			}
		}
	}

	// O(1) кольцевое вытеснение при достижении жёсткого потолка на шард.
	if len(sh.ring) < maxPerShard {
		sh.ring = append(sh.ring, nonce)
	} else {
		old := sh.ring[sh.head]
		delete(sh.entries, old)
		sh.ring[sh.head] = nonce
		sh.head = (sh.head + 1) % maxPerShard
	}
	sh.entries[nonce] = nowSec
	return true
}

func (c *NonceCache) Size() int {
	total := 0
	for i := range c.shards {
		c.shards[i].mu.Lock()
		total += len(c.shards[i].entries)
		c.shards[i].mu.Unlock()
	}
	return total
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

// deriveUserIDMask выводит одноразовую 8-байтовую маску из общего секрета X25519 + ephPub + nonce.
// Позволяет серверу расшифровать userID за 1 операцию ECDH и найти пользователя в map за O(1),
// сохраняя полную неразличимость байтов на проводе для пассивного наблюдателя.
func deriveUserIDMask(shared, ephPub, nonce []byte) [UserTagSize]byte {
	mac := hmac.New(sha256.New, shared)
	mac.Write([]byte("vsm-v2-uid-mask:"))
	mac.Write(ephPub)
	mac.Write(nonce)
	sum := mac.Sum(nil)
	var mask [UserTagSize]byte
	copy(mask[:], sum[:UserTagSize])
	return mask
}

func maskUserID(userID [8]byte, mask [UserTagSize]byte) [UserTagSize]byte {
	var out [UserTagSize]byte
	for i := 0; i < UserTagSize; i++ {
		out[i] = userID[i] ^ mask[i]
	}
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

// SessionKeys — сессионные AEAD-ключи. C2S/S2C — базовые ключи эпохи 0
// (совместимость с v2, GET-токены packet-up). C2SRoot/S2CRoot — корневой
// материал для In-Session Forward Secrecy Ratchet (rekey.go). C2SR/S2CR —
// готовые ротируемые обёртки (эпоха в nonce), эквивалентные базовым ключам
// до первой ротации. V3 — признак v3-сессии (клиент применил v3-AAD при
// seal handshake-блока): разрешает ratchet/эпохи packet-up. У классических
// v2-клиентов V3=false — их проводной формат не меняется вовсе.
type SessionKeys struct {
	UserName string
	C2S      cipher.AEAD
	S2C      cipher.AEAD
	C2SRoot  []byte
	S2CRoot  []byte
	C2SR     cipher.AEAD
	S2CR     cipher.AEAD
	V3       bool
}

// finishSessionKeys строит ротируемые обёртки из базовых AEAD и корней.
func finishSessionKeys(keys *SessionKeys) *SessionKeys {
	if keys.C2SRoot != nil {
		keys.C2SR = newRotatingAEAD(keys.C2S, keys.C2SRoot, RekeyDirC2S)
	} else {
		keys.C2SR = keys.C2S
	}
	if keys.S2CRoot != nil {
		keys.S2CR = newRotatingAEAD(keys.S2C, keys.S2CRoot, RekeyDirS2C)
	} else {
		keys.S2CR = keys.S2C
	}
	return keys
}

// v3AADLabel — доменный маркер v3-сессии в additional data handshake-блока.
// На проводе его нет: AEAD-тег связывает метку с шифртекстом, а сервер
// различает v3/v2 строго пробной расшифровкой (без magic-байтов и полей версии).
var v3AADLabel = []byte("vsm-v3-session")

// handshakeAAD формирует additional data handshake-блока из базовых байт
// ephPub||userTag (+ метка v3). База известна ДО сборки пакета — на сервере
// это packet[:40].
func handshakeAAD(base []byte, v3 bool) []byte {
	if !v3 {
		return base
	}
	out := make([]byte, 0, len(base)+len(v3AADLabel))
	out = append(out, base...)
	out = append(out, v3AADLabel...)
	return out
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
	uidMask := deriveUserIDMask(shared, ephPub, nonce[:])
	userTag := maskUserID(userID, uidMask)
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

	// v3-клиент связывает AEAD-тег handshake-блока с меткой версии (additional
	// data) — на проводе метки нет, сервер распознаёт пробной расшифровкой.
	aadBase := make([]byte, 0, EphPubSize+UserTagSize)
	aadBase = append(aadBase, ephPub...)
	aadBase = append(aadBase, userTag[:]...)
	aad := handshakeAAD(aadBase, true)

	ct := aead.Seal(nil, nonce[:], plain, aad)

	packet = make([]byte, 0, EphPubSize+UserTagSize+NonceSize+len(ct))
	packet = append(packet, ephPub...)
	packet = append(packet, userTag[:]...)
	packet = append(packet, nonce[:]...)
	packet = append(packet, ct...)
	return packet, c2sKey, s2cKey, hsKey, nonce, nil
}

// DebugUserIDMask — тестовый доступ к deriveUserIDMask (диагностика handshake).
func DebugUserIDMask(shared, ephPub, nonce []byte) [UserTagSize]byte {
	return deriveUserIDMask(shared, ephPub, nonce)
}

// DebugMaskUserID — тестовый доступ к maskUserID (диагностика handshake).
func DebugMaskUserID(tag [UserTagSize]byte, mask [UserTagSize]byte) [8]byte {
	return maskUserID(tag, mask)
}

// DebugDeriveKeys — тестовый доступ к deriveKeys (диагностика handshake).
func DebugDeriveKeys(shared, psk, ephPub, nonce []byte) (hsKey, c2sKey, s2cKey []byte, err error) {
	return deriveKeys(shared, psk, ephPub, nonce)
}

// VerifyClientHandshake проверяет первый бинарный пакет и возвращает сессионные AEAD и Ack-пакет.
// Сервер одновременно принимает классические v2-пакеты (X25519) и PQ-гибридные
// (X25519 + ML-KEM-768): различение строго по длине пакета и пробной расшифровке
// с проверкой AEAD-тега — без открытых magic-байтов и полей версии.
func VerifyClientHandshake(packet []byte, serverPriv *ecdh.PrivateKey, pqPriv *mlkem.DecapsulationKey768, reg *UserRegistry, replay *NonceCache) (*SessionKeys, []byte, error) {
	if len(packet) >= PQHandshakeMinLen {
		return verifyPQHandshake(packet, serverPriv, pqPriv, reg, replay)
	}
	return verifyClassicHandshake(packet, serverPriv, reg, replay)
}

func verifyClassicHandshake(packet []byte, serverPriv *ecdh.PrivateKey, reg *UserRegistry, replay *NonceCache) (*SessionKeys, []byte, error) {
	minLen := EphPubSize + UserTagSize + NonceSize + chacha20poly1305.Overhead + 9
	if len(packet) < minLen || len(packet) > 1024 {
		return nil, nil, ErrInvalidPacket
	}

	ephPubBytes := packet[:EphPubSize]
	maskedUserID := packet[EphPubSize : EphPubSize+UserTagSize]
	var nonce [NonceSize]byte
	copy(nonce[:], packet[EphPubSize+UserTagSize:EphPubSize+UserTagSize+NonceSize])
	ct := packet[EphPubSize+UserTagSize+NonceSize:]

	// O(1) аутентификация: сначала один X25519 ECDH (~60 мкс), затем XOR-демаскировка userID и map lookup.
	ephPub, err := ecdh.X25519().NewPublicKey(ephPubBytes)
	if err != nil {
		return nil, nil, ErrInvalidPacket
	}
	shared, err := serverPriv.ECDH(ephPub)
	if err != nil {
		return nil, nil, ErrAuthFailed
	}

	uidMask := deriveUserIDMask(shared, ephPubBytes, nonce[:])
	var rawTag [UserTagSize]byte
	copy(rawTag[:], maskedUserID)
	candidateID := maskUserID(rawTag, uidMask)

	matchedUser, ok := reg.LookupByID(candidateID)
	if !ok || matchedUser == nil {
		// Constant-time dummy key derivation + AEAD.Open выравнивает тайминг (убирает timing-оракул userID).
		var dummyPSK [32]byte
		if dHs, _, _, dErr := deriveKeys(shared, dummyPSK[:], ephPubBytes, nonce[:]); dErr == nil {
			if dAEAD, dErr2 := chacha20poly1305.New(dHs); dErr2 == nil {
				_, _ = dAEAD.Open(nil, nonce[:], ct, packet[:EphPubSize+UserTagSize])
			}
		}
		return nil, nil, ErrAuthFailed
	}

	hsKey, c2sKey, s2cKey, err := deriveKeys(shared, matchedUser.PSK[:], ephPubBytes, nonce[:])
	if err != nil {
		return nil, nil, ErrAuthFailed
	}
	return finishHandshakeVerify(packet, ephPubBytes, nonce, ct, hsKey, c2sKey, s2cKey, matchedUser, replay)
}

// OpenServerAck расшифровывает ACK сервера и собирает сессионные ключи клиента.
// Режим v3 клиент объявляет сам (его handshake всегда шифруется с v3-AAD-меткой;
// на проводе метки нет — сервер определяет режим пробной расшифровкой).
func OpenServerAck(ackPacket, hsKey, c2sKey, s2cKey, ephPubBytes []byte, reqNonce [NonceSize]byte, v3 bool) (*SessionKeys, error) {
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
	return finishSessionKeys(&SessionKeys{
		C2S:     c2sAEAD,
		S2C:     s2cAEAD,
		C2SRoot: append([]byte(nil), c2sKey...),
		S2CRoot: append([]byte(nil), s2cKey...),
		V3:      v3,
	}), nil
}

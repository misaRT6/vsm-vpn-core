package proto

// PQ-гибридный handshake (X25519 + ML-KEM-768, stdlib crypto/mlkem, FIPS 203).
//
// Формат PQ-пакета на проводе — надстройка над классическим v2 без единого
// открытого magic-байта или поля версии:
//
//	ephPub(32) || maskedTag(8) || nonce(12) || mlkemCT(1088) || AEAD-ct(9..537)
//
// Классический v2: ephPub(32) || maskedTag(8) || nonce(12) || AEAD-ct(9..537),
// длина 77..1024. PQ-пакет длиннее 1024 ровно на размер mlkem-шифртекста,
// поэтому различение — только по длине и пробной расшифровке с проверкой AEAD-тега.
//
// Общий секрет в PQ-режиме: HKDF-SHA256(X25519_shared || MLKEM768_shared || PSK).
// O(1) поиск пользователя сохранён: маска userID выводится из X25519-секрета и
// ML-KEM-секрета (оба сервер знает до поиска), дальше — тот же map lookup.

import (
	"crypto/ecdh"
	"crypto/hmac"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"time"

	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/hkdf"
)

const (
	// PQSeedSize — длина seed-а DecapsulationKey768 (crypto/mlkem).
	PQSeedSize = 64
	// PQPubSize — длина EncapsulationKey768 (1184 байта).
	PQPubSize = mlkem.EncapsulationKeySize768
	// PQCTSize — длина шифртекста ML-KEM-768 (1088 байт).
	PQCTSize = mlkem.CiphertextSize768
)

// Границы длины PQ-пакета на проводе: базовые 52 байта заголовка +
// mlkem-шифртекст + AEAD-блок (9 байт plaintext-минимум + 16 байт тег) +
// паддинг 16..512.
const (
	PQHandshakeMinLen = EphPubSize + UserTagSize + NonceSize + PQCTSize + 9 + chacha20poly1305.Overhead
	PQHandshakeMaxLen = EphPubSize + UserTagSize + NonceSize + PQCTSize + 512 + 9 + chacha20poly1305.Overhead
)

var (
	ErrPQNotConfigured = errors.New("pq handshake not configured on server")
	ErrPQInvalidPacket = errors.New("invalid pq handshake packet")
)

// IsPQHandshakePacketLen — классификация handshake-пакета по длине на проводе
// (та же граница, по которой VerifyClientHandshake выбирает ветку PQ).
func IsPQHandshakePacketLen(n int) bool { return n >= PQHandshakeMinLen }

// GeneratePQSeedB64 возвращает новый seed ML-KEM-768 (DecapsulationKey768)
// в base64url — значение для pqPrivateKey в конфиге сервера.
func GeneratePQSeedB64() (string, error) {
	dk, err := mlkem.GenerateKey768()
	if err != nil {
		return "", fmt.Errorf("mlkem keygen: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(dk.Bytes()), nil
}

// DerivePQPublicKeyB64 выводит публичный ключ ML-KEM-768 из seed-а
// (pqPrivateKey сервера -> pqPublicKey для клиента и vsm:// URI).
func DerivePQPublicKeyB64(seedB64 string) (string, error) {
	dk, err := ParsePQPrivateKeyB64(seedB64)
	if err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(dk.EncapsulationKey().Bytes()), nil
}

// ParsePQPrivateKeyB64 разбирает seed-ключ сервера из base64url.
func ParsePQPrivateKeyB64(seedB64 string) (*mlkem.DecapsulationKey768, error) {
	raw, err := base64.RawURLEncoding.DecodeString(seedB64)
	if err != nil {
		return nil, fmt.Errorf("pq private key: expected base64url seed: %w", err)
	}
	dk, err := mlkem.NewDecapsulationKey768(raw)
	if err != nil {
		return nil, fmt.Errorf("pq private key: %w", err)
	}
	return dk, nil
}

// ParsePQPublicKeyB64 разбирает публичный ключ сервера из base64url
// (значение параметра &pq= в vsm:// URI).
func ParsePQPublicKeyB64(pubB64 string) (*mlkem.EncapsulationKey768, error) {
	raw, err := base64.RawURLEncoding.DecodeString(pubB64)
	if err != nil {
		return nil, fmt.Errorf("pq public key: expected base64url: %w", err)
	}
	ek, err := mlkem.NewEncapsulationKey768(raw)
	if err != nil {
		return nil, fmt.Errorf("pq public key: %w", err)
	}
	return ek, nil
}

// deriveUserIDMaskPQ — PQ-версия маски userID: ключ HMAC включает оба секрета
// (X25519 и ML-KEM), поэтому пассивный наблюдатель и активный бот без ключей
// маску не выведут. Сервер вычисляет оба секрета до поиска пользователя —
// O(1) lookup сохранён.
func deriveUserIDMaskPQ(x25519Shared, mlkemShared, ephPub, nonce []byte) [UserTagSize]byte {
	mac := hmac.New(sha256.New, x25519Shared)
	mac.Write(mlkemShared)
	mac.Write([]byte("vsm-v3-uid-mask:"))
	mac.Write(ephPub)
	mac.Write(nonce)
	sum := mac.Sum(nil)
	var mask [UserTagSize]byte
	copy(mask[:], sum[:UserTagSize])
	return mask
}

// deriveKeysPQ — PQ-версия вывода сессионных ключей:
// HKDF-SHA256(X25519_shared || MLKEM768_shared || PSK).
// Раскладка вывода совпадает с классической deriveKeys (hsKey/c2sKey/s2cKey по 32).
func deriveKeysPQ(x25519Shared, mlkemShared, psk, ephPub, nonce []byte) (hsKey, c2sKey, s2cKey []byte, err error) {
	ikm := make([]byte, 0, len(x25519Shared)+len(mlkemShared)+len(psk))
	ikm = append(ikm, x25519Shared...)
	ikm = append(ikm, mlkemShared...)
	ikm = append(ikm, psk...)

	r := hkdf.New(sha256.New, ikm, nonce, append([]byte("vsm-v3-pq-session:"), ephPub...))
	buf := make([]byte, 96)
	if _, err := io.ReadFull(r, buf); err != nil {
		return nil, nil, nil, err
	}
	return buf[0:32], buf[32:64], buf[64:96], nil
}

// BuildClientHandshakePQ формирует PQ-гибридный handshake-пакет
// (X25519 + ML-KEM-768 encapsulation + ChaCha20-Poly1305) без открытых
// magic-байтов. Если pqPub == nil — используйте классический BuildClientHandshake.
func BuildClientHandshakePQ(serverPub *ecdh.PublicKey, pqPub *mlkem.EncapsulationKey768, psk [32]byte, userID [8]byte, serverTimeMs int64) (packet []byte, c2sKey, s2cKey, hsKey []byte, nonce [NonceSize]byte, err error) {
	if pqPub == nil {
		return nil, nil, nil, nil, nonce, ErrPQNotConfigured
	}
	ephPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, nil, nil, nonce, err
	}
	xShared, err := ephPriv.ECDH(serverPub)
	if err != nil {
		return nil, nil, nil, nil, nonce, err
	}
	mlkemShared, mlkemCT := pqPub.Encapsulate()
	if _, err := rand.Read(nonce[:]); err != nil {
		return nil, nil, nil, nil, nonce, err
	}

	ephPub := ephPriv.PublicKey().Bytes()
	uidMask := deriveUserIDMaskPQ(xShared, mlkemShared, ephPub, nonce[:])
	userTag := maskUserID(userID, uidMask)
	hsKey, c2sKey, s2cKey, err = deriveKeysPQ(xShared, mlkemShared, psk[:], ephPub, nonce[:])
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

	// PQ-сессия всегда v3: AEAD-тег связан с меткой версии (на проводе её нет).
	aadBase := make([]byte, 0, EphPubSize+UserTagSize)
	aadBase = append(aadBase, ephPub...)
	aadBase = append(aadBase, userTag[:]...)
	aad := handshakeAAD(aadBase, true)

	ct := aead.Seal(nil, nonce[:], plain, aad)

	packet = make([]byte, 0, EphPubSize+UserTagSize+NonceSize+PQCTSize+len(ct))
	packet = append(packet, ephPub...)
	packet = append(packet, userTag[:]...)
	packet = append(packet, nonce[:]...)
	packet = append(packet, mlkemCT...)
	packet = append(packet, ct...)
	return packet, c2sKey, s2cKey, hsKey, nonce, nil
}

// verifyPQHandshake — серверная проверка PQ-пакета: decapsulate ML-KEM-768,
// демаскировка userID, O(1) lookup, AEAD-проверка и общий хвост с классикой.
func verifyPQHandshake(packet []byte, serverPriv *ecdh.PrivateKey, pqPriv *mlkem.DecapsulationKey768, reg *UserRegistry, replay *NonceCache) (*SessionKeys, []byte, error) {
	if pqPriv == nil {
		return nil, nil, ErrPQNotConfigured
	}
	if len(packet) < PQHandshakeMinLen || len(packet) > PQHandshakeMaxLen {
		return nil, nil, ErrPQInvalidPacket
	}

	ephPubBytes := packet[:EphPubSize]
	maskedUserID := packet[EphPubSize : EphPubSize+UserTagSize]
	var nonce [NonceSize]byte
	copy(nonce[:], packet[EphPubSize+UserTagSize:EphPubSize+UserTagSize+NonceSize])
	mlkemCT := packet[EphPubSize+UserTagSize+NonceSize : EphPubSize+UserTagSize+NonceSize+PQCTSize]
	ct := packet[EphPubSize+UserTagSize+NonceSize+PQCTSize:]

	ephPub, err := ecdh.X25519().NewPublicKey(ephPubBytes)
	if err != nil {
		return nil, nil, ErrPQInvalidPacket
	}
	xShared, err := serverPriv.ECDH(ephPub)
	if err != nil {
		return nil, nil, ErrAuthFailed
	}
	mlkemShared, derr := pqPriv.Decapsulate(mlkemCT)
	if derr != nil {
		return nil, nil, ErrAuthFailed
	}

	uidMask := deriveUserIDMaskPQ(xShared, mlkemShared, ephPubBytes, nonce[:])
	var rawTag [UserTagSize]byte
	copy(rawTag[:], maskedUserID)
	candidateID := maskUserID(rawTag, uidMask)

	matchedUser, ok := reg.LookupByID(candidateID)
	if !ok || matchedUser == nil {
		// Constant-time dummy-вывод + AEAD.Open выравнивают тайминг (без timing-оракула userID).
		var dummyPSK [32]byte
		if dHs, _, _, dErr := deriveKeysPQ(xShared, mlkemShared, dummyPSK[:], ephPubBytes, nonce[:]); dErr == nil {
			if dAEAD, dErr2 := chacha20poly1305.New(dHs); dErr2 == nil {
				_, _ = dAEAD.Open(nil, nonce[:], ct, packet[:EphPubSize+UserTagSize])
			}
		}
		return nil, nil, ErrAuthFailed
	}

	hsKey, c2sKey, s2cKey, err := deriveKeysPQ(xShared, mlkemShared, matchedUser.PSK[:], ephPubBytes, nonce[:])
	if err != nil {
		return nil, nil, ErrAuthFailed
	}
	return finishHandshakeVerify(packet, ephPubBytes, nonce, ct, hsKey, c2sKey, s2cKey, matchedUser, replay)
}

// finishHandshakeVerify — общий хвост классической и PQ-проверки: AEAD-open
// handshake-блока (проба v3-AAD, затем классического — различение версий строго
// по AEAD-тегу), проверка времени/replay/состояния пользователя, сборка
// сессионных ключей и Ack-пакета.
func finishHandshakeVerify(packet []byte, ephPubBytes []byte, nonce [NonceSize]byte, ct, hsKey, c2sKey, s2cKey []byte, matchedUser *UserKey, replay *NonceCache) (*SessionKeys, []byte, error) {
	hsAEAD, err := chacha20poly1305.New(hsKey)
	if err != nil {
		return nil, nil, ErrAuthFailed
	}

	// Пробная расшифровка: сначала v3-AAD (метка версии), затем классический v2-AAD.
	// Ни один байт версии не передаётся по проводу — только AEAD-тег.
	aadBase := packet[:EphPubSize+UserTagSize]
	plain, v3Err := hsAEAD.Open(nil, nonce[:], ct, handshakeAAD(aadBase, true))
	v3 := v3Err == nil
	if !v3 {
		plain, err = hsAEAD.Open(nil, nonce[:], ct, handshakeAAD(aadBase, false))
	}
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

	// Ack: инвертируем первый байт nonce как ackNonce и шифруем случайный блок + serverTime.
	var ackNonce [NonceSize]byte
	copy(ackNonce[:], nonce[:])
	ackNonce[0] ^= 0xff

	var padLenB [2]byte
	_, _ = rand.Read(padLenB[:])
	ackPadLen := 16 + int(binary.BigEndian.Uint16(padLenB[:])%497)
	ackPlain := make([]byte, 8+ackPadLen)
	binary.BigEndian.PutUint64(ackPlain[0:8], uint64(nowSec))
	_, _ = rand.Read(ackPlain[8:])
	ackPacket := hsAEAD.Seal(nil, ackNonce[:], ackPlain, ephPubBytes)

	return finishSessionKeys(&SessionKeys{
		UserName: matchedUser.Name,
		C2S:      c2sAEAD,
		S2C:      s2cAEAD,
		C2SRoot:  append([]byte(nil), c2sKey...),
		S2CRoot:  append([]byte(nil), s2cKey...),
		V3:       v3,
	}), ackPacket, nil
}

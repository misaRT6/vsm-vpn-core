package panel

// TOTP (RFC 6238) — pure-Go на stdlib (VSM v5).
//
// HMAC-SHA1, шаг 30 c, 6 цифр, окно проверки ±1 шаг (±30 c — терпимо к
// рассинхрону часов, но не к брутфорсу). Секрет — base32 (RFC 4648, без
// паддинга в otpauth:// URI). Генерация: 20 случайных байт.
//
// Использование: админ включает 2FA в настройках панели (totpEnabled +
// totpSecret), при логине требует код из приложения-аутентификатора.

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"fmt"
	"net/url"
	"strings"
	"time"
)

// totpPeriod — шаг TOTP (RFC 6238, дефолт 30 c).
const totpPeriod = 30

// totpDigits — число цифр кода.
const totpDigits = 6

// totpSkew — окно проверки: ±1 шаг (±30 c).
const totpSkew = 1

var b32NoPad = base32.StdEncoding.WithPadding(base32.NoPadding)

// GenerateTOTPSecret — новый случайный секрет (base32, без паддинга).
func GenerateTOTPSecret() (string, error) {
	raw := make([]byte, 20)
	if _, err := rand.Read(raw); err != nil {
		return "", fmt.Errorf("totp secret: %w", err)
	}
	return b32NoPad.EncodeToString(raw), nil
}

// totpCode — TOTP-код для секрета в момент t (RFC 6238 §4.2: HMAC-SHA1,
// динамическое усечение, 6 цифр). Чистая функция.
func totpCode(secretB32 string, t time.Time) (string, error) {
	key, err := b32NoPad.DecodeString(strings.ToUpper(strings.TrimRight(secretB32, "=")))
	if err != nil {
		return "", fmt.Errorf("totp secret base32: %w", err)
	}
	counter := uint64(t.Unix()) / totpPeriod
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], counter)
	mac := hmac.New(sha1.New, key)
	mac.Write(msg[:])
	sum := mac.Sum(nil)
	// Динамическое усечение (RFC 4226 §5.3).
	off := sum[len(sum)-1] & 0x0f
	code := (binary.BigEndian.Uint32(sum[off:off+4]) & 0x7fffffff) % 1_000_000
	return fmt.Sprintf("%0*d", totpDigits, code), nil
}

// VerifyTOTP — проверка кода с окном ±totpSkew шагов (constant-time сравнение
// на каждый кандидат). Пустой код/секрет — false.
func VerifyTOTP(secretB32, code string, now time.Time) bool {
	secretB32 = strings.ToUpper(strings.TrimRight(strings.TrimSpace(secretB32), "="))
	code = strings.TrimSpace(code)
	if secretB32 == "" || len(code) != totpDigits {
		return false
	}
	for d := -totpSkew; d <= totpSkew; d++ {
		want, err := totpCode(secretB32, now.Add(time.Duration(d)*totpPeriod*time.Second))
		if err != nil {
			return false
		}
		if subtle.ConstantTimeCompare([]byte(want), []byte(code)) == 1 {
			return true
		}
	}
	return false
}

// TOTPProvisioningURI — otpauth:// URI для QR-кода приложения-аутентификатора.
func TOTPProvisioningURI(secretB32, account, issuer string) string {
	label := url.PathEscape(issuer + ":" + account)
	q := url.Values{}
	q.Set("secret", strings.ToUpper(strings.TrimRight(secretB32, "=")))
	q.Set("issuer", issuer)
	q.Set("algorithm", "SHA1")
	q.Set("digits", fmt.Sprintf("%d", totpDigits))
	q.Set("period", fmt.Sprintf("%d", totpPeriod))
	return fmt.Sprintf("otpauth://totp/%s?%s", label, q.Encode())
}

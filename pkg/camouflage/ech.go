package camouflage

// ECH (Encrypted ClientHello) поверх DoH (VSM v5).
//
// ECH шифрует весь ClientHello (включая SNI) внутри outer hello — DPI больше
// не видит домен туннеля. Конфиги ECH сервер публикует в DNS HTTPS-записи
// (RR type 65, SVCB-параметр ech=0x0005).
//
// Поток работы при echEnabled: true:
//  1. Ленивый (на первом TLS-dial) запрос DoH type=65 через существующий
//     uTLS DoH-клиент движка (dohClient — сам ходит по uTLS http/1.1).
//  2. Парсинг ECHConfigList из ответа (RFC 3597 hex, SVCB-презентация или
//     сырой wire-формат RR) с TTL-кэшем (TTL записи, максимум 1 час).
//  3. Список передаётся в utls.Config.EncryptedClientHelloConfigList.
//  4. Если ECH у сервера нет или отклонён (ECHRejectionError / любая ошибка
//     handshake) — МГНОВЕННЫЙ фоллбэк на обычный ClientHello (тот же
//     dialUTLS с тем же fragConn-обёртыванием), отказ кэшируется на 10 минут.
//
// ECH применяется только к соединениям с CDN (dialTLSFront): DoH-клиент
// использует dialUTLS без ECH, чтобы не зациклить резолвинг.

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	utls "github.com/refraction-networking/utls"
)

const (
	// svcbKeyECH — SVCB/HTTPS-параметр ECHConfigList (RFC 9460 §8).
	svcbKeyECH = 0x0005
	// echConfigVersion — TLS-esni 0xfe0d (draft-ietf-tls-esni-13+).
	echConfigVersion = 0xfe0d
	// echRejectionCooldown — кэш отказа ECH: реконнекты не платят двойной handshake.
	echRejectionCooldown = 10 * time.Minute
	// echMaxTTL — потолок TTL ECH-конфигов (DNS TTL может быть у хостеров огромным).
	echMaxTTL = time.Hour
)

// echState — лениво подгруженный ECHConfigList активного CDN с TTL.
type echState struct {
	mu        sync.Mutex
	configs   []byte
	expiresAt time.Time
	fetched   bool
	// rejectedUntil — unix-сек, до которого ECH не пытаемся (сервер отклонил/нет ECH).
	rejectedUntil atomic.Int64
}

// fetchECHConfigs резолвит ECHConfigList для host через DoH HTTPS-запись (type 65).
// Ошибки резолвинга/парсинга НЕ блокируют туннель: (nil, 0, nil) — просто работаем без ECH.
func (e *BrowserEngine) fetchECHConfigs(ctx context.Context, host string) (cfgList []byte, ttl time.Duration) {
	if e.cfg.DoHServer == "" {
		return nil, 0
	}
	reqURL := fmt.Sprintf("%s?name=%s&type=65", strings.TrimRight(e.cfg.DoHServer, "/"), url.QueryEscape(host))
	req, err := newDoHRequest(ctx, reqURL, e.cfg.UserAgent)
	if err != nil {
		return nil, 0
	}
	resp, err := e.dohClient.Do(req)
	if err != nil {
		return nil, 0
	}
	defer resp.Body.Close()

	var doc struct {
		Answer []struct {
			Name string `json:"name"`
			Type int    `json:"type"`
			TTL  int    `json:"TTL"`
			Data string `json:"data"`
		} `json:"Answer"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 16384)).Decode(&doc); err != nil {
		return nil, 0
	}
	for _, ans := range doc.Answer {
		if ans.Type != 65 {
			continue
		}
		cfgList := parseECHConfigListPresentation(ans.Data)
		if len(cfgList) == 0 {
			continue
		}
		ttl := time.Duration(ans.TTL) * time.Second
		if ttl <= 0 {
			ttl = 5 * time.Minute
		}
		if ttl > echMaxTTL {
			ttl = echMaxTTL
		}
		return cfgList, ttl
	}
	return nil, 0
}

// echConfigsFor возвращает актуальный ECHConfigList активного CDN (TTL-кэш).
// nil — ECH недоступен (нет DoH, нет HTTPS RR, отклонён сервером).
func (e *BrowserEngine) echConfigsFor(ctx context.Context, host string) []byte {
	st := e.ech
	if st == nil {
		return nil
	}
	now := time.Now()
	st.mu.Lock()
	defer st.mu.Unlock()
	if st.rejectedUntil.Load() > now.Unix() {
		return nil
	}
	if st.fetched && now.Before(st.expiresAt) {
		return st.configs
	}
	// DoH-запрос под мьютексом: параллельные dial'ы не дублируют резолвинг.
	cfgList, ttl := e.fetchECHConfigs(ctx, host)
	st.fetched = true
	if len(cfgList) == 0 {
		// Нет ECH у домена — короткий cooldown, чтобы не дёргать DoH на каждый dial.
		st.rejectedUntil.Store(now.Add(echRejectionCooldown).Unix())
		st.configs = nil
		st.expiresAt = time.Time{}
		return nil
	}
	st.configs = cfgList
	st.expiresAt = now.Add(ttl)
	return st.configs
}

// markECHRejected — мгновенный фоллбэк-кэш: ECH отклонён/сломан, работаем plain.
func (e *BrowserEngine) markECHRejected() {
	st := e.ech
	if st == nil {
		return
	}
	st.mu.Lock()
	st.rejectedUntil.Store(time.Now().Add(echRejectionCooldown).Unix())
	st.configs = nil
	st.fetched = false // retry configs после cooldown
	st.mu.Unlock()
}

// echEnabledNow — включён ли режим ECH прямо сейчас (конфиг + не в cooldown):
// rejectedUntil — дедлайн, ДО которого ECH заблокирован после отказа.
func (e *BrowserEngine) echEnabledNow() bool {
	return e.cfg.ECHEnabled && e.ech != nil && time.Now().Unix() >= e.ech.rejectedUntil.Load()
}

// dialTLSFront — TLS-конн к CDN с ECH (если включён) и мгновенным фоллбэком
// на обычный ClientHello: попытка с ECHConfigList, любая ошибка handshake —
// та же попытка без ECH (plain hello + fragConn сохраняются в обоих случаях).
func (e *BrowserEngine) dialTLSFront(ctx context.Context, serverName, addr string, alpn []string) (net.Conn, error) {
	if !e.echEnabledNow() {
		return e.dialUTLS(ctx, serverName, addr, alpn)
	}
	if cfgList := e.echConfigsFor(ctx, serverName); len(cfgList) > 0 {
		conn, err := e.dialUTLSECH(ctx, serverName, addr, alpn, cfgList)
		if err == nil {
			return conn, nil
		}
		// Отклонён/не поддержан — мгновенный plain-фоллбэк.
		if isECHRejection(err) {
			log.Printf("[vsm-camo] ECH отклонён сервером %s — фоллбэк на обычный ClientHello", serverName)
		}
		e.markECHRejected()
	}
	return e.dialUTLS(ctx, serverName, addr, alpn)
}

// dialUTLSECH — dialUTLS с ECHConfigList в utls.Config.
// Ломается только handshake с ECH; подсоединение и фрагментация те же.
func (e *BrowserEngine) dialUTLSECH(ctx context.Context, serverName, addr string, alpn []string, echList []byte) (net.Conn, error) {
	return e.dialUTLS(ctx, serverName, addr, alpn, withECH(echList))
}

// dialOpt — опция dialUTLS (единственная — ECHConfigList).
type dialOpt func(*utls.Config)

func withECH(echList []byte) dialOpt {
	return func(cfg *utls.Config) {
		cfg.EncryptedClientHelloConfigList = echList
		// ECH требует TLS 1.3; uTLS сам поднимет MinVersion при ECH (документация
		// поля EncryptedClientHelloConfigList), поэтому MinVersion здесь не трогаем.
	}
}

// isECHRejection — типизированный распознаватель отказа ECH от uTLS.
func isECHRejection(err error) bool {
	var echErr *utls.ECHRejectionError
	return errors.As(err, &echErr)
}

// parseECHConfigListPresentation разбирает «презентационный» формат data из
// DoH JSON: либо RFC 3597 (\# 33 0001fe0d...), либо SVCB-строка с ech=base64.
func parseECHConfigListPresentation(data string) []byte {
	data = strings.TrimSpace(data)
	if strings.HasPrefix(data, `\#`) {
		// RFC 3597: \# <len> <hex>
		fields := strings.Fields(data[2:])
		if len(fields) < 2 {
			return nil
		}
		raw, err := hex.DecodeString(strings.Join(fields[1:], ""))
		if err != nil {
			return nil
		}
		return parseECHFromHTTPSWire(raw)
	}
	// SVCB-презентация: ключ=значение через пробел (alpn="h3,h2" ech=base64url).
	for _, tok := range strings.Fields(data) {
		if !strings.HasPrefix(strings.ToLower(tok), "ech=") {
			continue
		}
		val := tok[4:]
		val = strings.Trim(val, `"`)
		if val == "" {
			return nil
		}
		for _, enc := range []*base64.Encoding{
			base64.StdEncoding,
			base64.RawStdEncoding,
			base64.URLEncoding,
			base64.RawURLEncoding,
		} {
			if raw, err := enc.DecodeString(val); err == nil {
				return raw
			}
		}
		return nil
	}
	return nil
}

// parseECHFromHTTPSWire извлекает ECHConfigList из wire-формата HTTPS RR:
// [priority u16][targetName (DNS-имя)][params: [key u16][len u16][value]].
// Нас интересует параметр key=0x0005 (ech).
func parseECHFromHTTPSWire(rdata []byte) []byte {
	if len(rdata) < 4 {
		return nil
	}
	pos := 2 // priority
	// targetName: DNS-имя в wire-формате (len-байт меток, 0 — конец).
	for pos < len(rdata) {
		l := int(rdata[pos])
		pos++
		if l == 0 {
			break
		}
		pos += l
	}
	for pos+4 <= len(rdata) {
		key := binary.BigEndian.Uint16(rdata[pos : pos+2])
		valLen := int(binary.BigEndian.Uint16(rdata[pos+2 : pos+4]))
		pos += 4
		if pos+valLen > len(rdata) {
			return nil
		}
		if key == svcbKeyECH {
			val := rdata[pos : pos+valLen]
			// Значение — ECHConfigList (сам валидирует внутренние длины).
			if validECHConfigList(val) {
				out := make([]byte, len(val))
				copy(out, val)
				return out
			}
			return nil
		}
		pos += valLen
	}
	return nil
}

// validECHConfigList — структурная валидация ECHConfigList:
// список [len u16] ECHConfig: [version u16][len u16][content: key_id u16,
// contents_len u16, public_name [len u8], max_name_len u8, pub_key [len u8],
// suites [len u16]].
func validECHConfigList(list []byte) bool {
	if len(list) < 2 {
		return false
	}
	total := int(binary.BigEndian.Uint16(list[:2]))
	if 2+total != len(list) {
		return false
	}
	pos := 2
	for pos < len(list) {
		if pos+4 > len(list) {
			return false
		}
		version := binary.BigEndian.Uint16(list[pos : pos+2])
		cfgLen := int(binary.BigEndian.Uint16(list[pos+2 : pos+4]))
		pos += 4
		if pos+cfgLen > len(list) {
			return false
		}
		_ = version // известные версии 0xfe0d/0xfe0e принимаем, неизвестные пропускаем
		pos += cfgLen
	}
	return pos == len(list)
}

// newDoHRequest — DoH GET-запрос с браузерными Accept/UA (общий для type=A и type=65).
func newDoHRequest(ctx context.Context, reqURL, userAgent string) (*http.Request, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, reqURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/dns-json")
	req.Header.Set("User-Agent", userAgent)
	return req, nil
}

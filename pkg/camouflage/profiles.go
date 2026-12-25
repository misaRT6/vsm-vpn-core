package camouflage

// Мульти-браузерные отпечатки (VSM v5).
//
// Раньше движок маскировался только под Chrome 133 (uTLS HelloChrome + Chrome
// H2 SETTINGS + Chrome-заголовки). Теперь доступны три согласованных профиля —
// chrome133, firefox135, safari18 — и режим random, который фиксирует один
// профиль на ВСЮ сессию клиента (один раз при создании движка): отпечаток
// не «скачет» внутри одного TLS/H2-соединения, как у настоящего браузера.
//
// Каждый профиль согласован по всем слоям:
//   - uTLS ClientHelloID (TLS-отпечаток),
//   - HTTP/2 SETTINGS + CONNECTION_FLOW + порядок псевдозаголовков (Akamai),
//   - User-Agent, Sec-CH-UA (только Chromium), Accept/Sec-Fetch набор.
//
// Значения H2 SETTINGS для chrome133 — точные Akamai-значения Chrome 133
// (не изменялись с v4). Значения firefox135/safari18 — приближения реальных
// Akamai-отпечатков; главное — их внутренняя согласованность с UA профиля.

import (
	fhttp2 "github.com/bogdanfinn/fhttp/http2"
	utls "github.com/refraction-networking/utls"
	"strings"
)

// Имена профилей browserProfile (camouflage.Config.BrowserProfile).
const (
	BrowserProfileChrome133  = "chrome133"
	BrowserProfileFirefox135 = "firefox135"
	BrowserProfileSafari18   = "safari18"
	BrowserProfileRandom     = "random"
)

// browserProfileSpec — согласованный отпечаток одного браузера.
type browserProfileSpec struct {
	name string

	helloID utls.ClientHelloID

	userAgent      string
	acceptEncoding string
	accept         string   // Accept для fetch/XHR-запросов (doBrowserGET)
	htmlAccept     string   // Accept для навигации (doPageNavigate)
	secCHUA        string   // "" — браузер не отправляет Sec-CH-UA
	sendSecFetch   bool     // Safari не отправляет Sec-Fetch-* заголовки
	headerOrder    []string // порядок обычных заголовков на H2 (nil = как раньше)

	h2Settings        map[fhttp2.SettingID]uint32
	h2SettingsOrder   []fhttp2.SettingID
	connectionFlow    uint32
	pseudoHeaderOrder []string
}

// chrome133Profile — ТОЧНО те же значения, что использовались в v2–v4:
// инвариант «Chrome 133 fhttp fingerprint не деградировал».
var chrome133Profile = browserProfileSpec{
	name:           BrowserProfileChrome133,
	helloID:        utls.HelloChrome_Auto,
	userAgent:      DefaultUA,
	acceptEncoding: ChromeAcceptEncoding,
	accept:         "*/*",
	htmlAccept:     "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8",
	secCHUA:        ChromeSecCHUA,
	sendSecFetch:   true,
	headerOrder:    nil, // Chrome-профиль сохраняет исторический порядок fhttp

	// Akamai Chrome 133: 1:65536;2:0;4:6291456;6:262144|15663105|0|m,a,s,p
	h2Settings: map[fhttp2.SettingID]uint32{
		fhttp2.SettingHeaderTableSize:   65536,
		fhttp2.SettingEnablePush:        0,
		fhttp2.SettingInitialWindowSize: 6291456,
		fhttp2.SettingMaxHeaderListSize: 262144,
	},
	h2SettingsOrder: []fhttp2.SettingID{
		fhttp2.SettingHeaderTableSize,
		fhttp2.SettingEnablePush,
		fhttp2.SettingInitialWindowSize,
		fhttp2.SettingMaxHeaderListSize,
	},
	connectionFlow:    15663105,
	pseudoHeaderOrder: []string{":method", ":authority", ":scheme", ":path"},
}

// firefox135Profile — Firefox 135: без Sec-CH-UA, с Sec-Fetch-* и своим
// набором H2 SETTINGS (больше стартовое окно потока, другой поток соединения).
var firefox135Profile = browserProfileSpec{
	name:           BrowserProfileFirefox135,
	helloID:        utls.HelloFirefox_Auto,
	userAgent:      DefaultFirefoxUA,
	acceptEncoding: "gzip, deflate, br, zstd",
	accept:         "*/*",
	htmlAccept:     "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8",
	secCHUA:        "", // Firefox не отправляет Client Hints
	sendSecFetch:   true,
	headerOrder: []string{
		"user-agent", "accept", "accept-language", "accept-encoding",
		"referer", "origin", "sec-fetch-site", "sec-fetch-mode",
		"sec-fetch-dest", "cache-control", "content-type",
	},

	// Akamai Firefox (приближение): 1:65536;4:131072;5:131072|12517377|0
	h2Settings: map[fhttp2.SettingID]uint32{
		fhttp2.SettingHeaderTableSize:   65536,
		fhttp2.SettingInitialWindowSize: 131072,
		fhttp2.SettingMaxFrameSize:      131072,
	},
	h2SettingsOrder: []fhttp2.SettingID{
		fhttp2.SettingHeaderTableSize,
		fhttp2.SettingInitialWindowSize,
		fhttp2.SettingMaxFrameSize,
	},
	connectionFlow:    12517377,
	pseudoHeaderOrder: []string{":method", ":path", ":authority", ":scheme"},
}

// safari18Profile — Safari 18: без Sec-CH-UA И без Sec-Fetch-* (Safari их
// не отправляет), минимальный Accept-Encoding без zstd.
var safari18Profile = browserProfileSpec{
	name:           BrowserProfileSafari18,
	helloID:        utls.HelloSafari_Auto,
	userAgent:      DefaultSafariUA,
	acceptEncoding: "gzip, deflate, br",
	accept:         "*/*",
	htmlAccept:     "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
	secCHUA:        "",
	sendSecFetch:   false,
	headerOrder: []string{
		"user-agent", "accept", "accept-language", "accept-encoding",
		"referer", "origin", "content-type",
	},

	// Akamai Safari (приближение): 1:4096;4:2097152|4194304|0
	h2Settings: map[fhttp2.SettingID]uint32{
		fhttp2.SettingHeaderTableSize:   4096,
		fhttp2.SettingInitialWindowSize: 2097152,
	},
	h2SettingsOrder: []fhttp2.SettingID{
		fhttp2.SettingHeaderTableSize,
		fhttp2.SettingInitialWindowSize,
	},
	connectionFlow:    4194304,
	pseudoHeaderOrder: []string{":method", ":authority", ":scheme", ":path"},
}

// browserProfiles — фиксируемый набор для random-ротации.
var browserProfiles = []*browserProfileSpec{
	&chrome133Profile,
	&firefox135Profile,
	&safari18Profile,
}

// resolveBrowserProfile — чистая функция выбора профиля по конфигу.
// Приоритет: явный browserProfile > legacy utlsFingerprint > chrome133 (default).
// random выбирает один профиль из трёх СЛУЧАЙНО — вызывающий фиксирует
// результат на всю сессию (хранится в движке, не пересчитывается per-request).
func resolveBrowserProfile(browserProfile, legacyFingerprint string) *browserProfileSpec {
	switch normalizeProfileName(browserProfile) {
	case BrowserProfileChrome133:
		return &chrome133Profile
	case BrowserProfileFirefox135:
		return &firefox135Profile
	case BrowserProfileSafari18:
		return &safari18Profile
	case BrowserProfileRandom:
		return browserProfiles[randRange(0, len(browserProfiles)-1)]
	}

	// Legacy utlsFingerprint (v2–v4 совместимость): старые конфиги без
	// browserProfile ведут себя так же, как раньше.
	switch legacyFingerprintName(legacyFingerprint) {
	case "firefox":
		return &firefox135Profile
	case "safari", "ios":
		return &safari18Profile
	default:
		// chrome | edge | ios-edge | random-legacy | пусто — Chrome-отпечаток.
		return &chrome133Profile
	}
}

// normalizeProfileName нормализует имя профиля ("" и неизвестное — не профиль).
func normalizeProfileName(name string) string {
	return strings.ToLower(strings.TrimSpace(name))
}

// legacyFingerprintName — каноническое имя старого utlsFingerprint.
func legacyFingerprintName(fp string) string {
	switch strings.ToLower(strings.TrimSpace(fp)) {
	case "firefox":
		return "firefox"
	case "safari":
		return "safari"
	case "ios":
		return "ios"
	default:
		return "chrome"
	}
}

// DefaultUAForBrowserProfile — UA, согласованный с профилем browserProfile
// (панель использует его для новых профилей; legacy utlsFingerprint — через
// DefaultUAForFingerprint).
func DefaultUAForBrowserProfile(name string) string {
	switch normalizeProfileName(name) {
	case BrowserProfileFirefox135:
		return DefaultFirefoxUA
	case BrowserProfileSafari18:
		return DefaultSafariUA
	case BrowserProfileRandom:
		// random неизвестен до старта — движок сам выставит UA профиля,
		// если конфиг не задаёт UA явно.
		return ""
	default:
		return DefaultUA
	}
}

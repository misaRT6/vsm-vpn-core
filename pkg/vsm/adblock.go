package vsm

// Edge AdBlock / Anti-Tracker (VSM v5).
//
// Опция adblockEnabled (+ adblockListFile с hosts/domains-списком) режет
// запросы к рекламным/трекинговым доменам ДО net.Dial: браузер пользователя
// получает мгновенный отказ соединения, а трафик к трекерам вообще не
// покидает сервер.
//
// Проверка O(1): точное совпадение — lookup в хэш-таблице; суффикс
// («пример: любой поддомен doubleclick.net») — не более len(labels)
// lookup'ов по хэш-таблице суффиксов (константа, обычно 1–3), без
// перебора списка и без regex. Рассчитано на 60k+ пользователей и
// списки в сотни тысяч доменов.
//
// Встроен базовый список известных трекеров/рекламных сетей; файл
// adblockListFile ДОБАВЛЯЕТ домены к встроенному (формат hosts:0.0.0.0
// domain, ||domain^ или просто домен; комментарии #/!/").

import (
	"bufio"
	"os"
	"strings"
)

// adblockFilter — иммутабельный (после загрузки) фильтр доменов.
type adblockFilter struct {
	exact  map[string]struct{} // полное совпадение домена
	suffix map[string]struct{} // поддомены: host == s или host endswith "."+s
}

// adblockBaseList — встроенный базовый список трекеров/рекламы (VSM v5).
var adblockBaseList = []string{
	// Google Ads / Analytics / DoubleClick
	"google-analytics.com", "googletagmanager.com", "googlesyndication.com",
	"doubleclick.net", "googletagservices.com", "googleadservices.com",
	"adservice.google.com", "pagead2.googlesyndication.com",
	"app-measurement.com", "crashlytics.com", "firebaseio.com",
	// Meta / Facebook / Instagram
	"connect.facebook.net", "facebook.net", "graph.facebook.com",
	"analytics.tiktok.com", "ads.tiktok.com", "ads-twitter.com",
	"ads.linkedin.com", "px.ads.linkedin.com",
	// Аналитика/трекеры
	"scorecardresearch.com", "quantserve.com", "quantcount.com",
	"hotjar.com", "hotjar.io", "mixpanel.com", "segment.io",
	"segment.com", "amplitude.com", "matomo.cloud", "heap.io",
	"heapanalytics.com", "fullstory.com", "mouseflow.com",
	"crazyegg.com", "luckyorange.com", "clicktale.net",
	"criteo.com", "criteo.net", "outbrain.com", "taboola.com",
	"pubmatic.com", "rubiconproject.com", "openx.net",
	"casalemedia.com", "adnxs.com", "adsystem.com",
	// Mail.ru / VK / Яндекс-метрики
	"mc.yandex.ru", "an.yandex.ru", "yandex.ru/clck",
	"adfox.ru", "top-fwz1.mail.ru", "ad.mail.ru", "vk.com/rtrg",
	"vk.com/js/api/openapi.js",
	// Misc trackers / fingerprinting
	"branch.io", "appsflyer.com", "adjust.com", "kochava.com",
	"onesignal.com", "pushwoosh.com", "instabot.io",
	"chartboost.com", "ironsrc.com", "unityads.unity3d.com",
	"applovin.com", "vungle.com", "inmobi.com", "mopub.com",
	"sentry.io", "bugsnag.com", "newrelic.com", "nr-data.net",
	"optimizely.com", "abtasty.com", "vwo.com",
}

func newAdblockFilter() *adblockFilter {
	f := &adblockFilter{
		exact:  make(map[string]struct{}, 128),
		suffix: make(map[string]struct{}, 128),
	}
	f.addDomains(adblockBaseList)
	return f
}

// addDomains добавляет домены: точное имя идёт в exact, а для возможности
// резать поддомены вместе с ним — ещё и в suffix (lookup O(1) на уровень).
func (f *adblockFilter) addDomains(domains []string) {
	for _, d := range domains {
		d = normalizeAdblockDomain(d)
		if d == "" || isAdblockMetaLine(d) {
			continue
		}
		if strings.HasPrefix(d, "*.") {
			d = d[2:]
		}
		if d == "" {
			continue
		}
		f.exact[d] = struct{}{}
		f.suffix[d] = struct{}{}
	}
}

// normalizeAdblockDomain приводит строку списка к домену (нижний регистр,
// без ведущих/хвостовых точек).
func normalizeAdblockDomain(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	s = strings.TrimPrefix(s, "||")
	s = strings.TrimSuffix(s, "^")
	return strings.Trim(s, ".")
}

// isAdblockMetaLine отсекает комментарии/пустые строки hosts-формата.
func isAdblockMetaLine(s string) bool {
	if s == "" {
		return true
	}
	switch s[0] {
	case '#', '!', '/':
		return true
	}
	return false
}

// Blocked — O(1)-проверка домена (точное совпадение + суффиксы по уровням).
// Пустой фильтр/домен — false (nil-безопасно для выключенного adblock).
func (f *adblockFilter) Blocked(host string) bool {
	if f == nil {
		return false
	}
	h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if h == "" {
		return false
	}
	if _, ok := f.exact[h]; ok {
		return true
	}
	// Суффиксная проверка: parent.example.com ловится правилом example.com.
	// Число итераций = число меток домена (константа ≤ 6-8), каждая — O(1).
	for {
		dot := strings.IndexByte(h, '.')
		if dot <= 0 || dot == len(h)-1 {
			return false
		}
		h = h[dot+1:]
		if _, ok := f.suffix[h]; ok {
			return true
		}
	}
}

// loadAdblockFilter — встроенный список + домены из файла (hosts/domains).
// Файл не читается — ошибка вызывающему (сервер стартует без adblock,
// ошибка не проглатывается).
func loadAdblockFilter(listFile string) (*adblockFilter, error) {
	f := newAdblockFilter()
	if strings.TrimSpace(listFile) == "" {
		return f, nil
	}
	file, err := os.Open(listFile)
	if err != nil {
		return nil, err
	}
	defer file.Close()

	var domains []string
	sc := bufio.NewScanner(file)
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if isAdblockMetaLine(line) {
			continue
		}
		// hosts-формат: "0.0.0.0 domain" / "127.0.0.1 domain"
		fields := strings.Fields(line)
		if len(fields) >= 2 && isAdblockIPField(fields[0]) {
			line = fields[1]
		}
		domains = append(domains, line)
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	f.addDomains(domains)
	return f, nil
}

func isAdblockIPField(s string) bool {
	// Только IPv4-заглушки hosts-формата; IPv6 в hosts для наших задач не нужен.
	return s == "0.0.0.0" || s == "127.0.0.1"
}

// adblockFilter — снапшот активного фильтра под cfgMu.RLock: UpdateConfig
// (hot-reload) пишет s.adblock под блокировкой, трафик-путь читает без неё —
// прямой доступ был бы гонкой данных при одновременном reload и трафике.
func (s *EdgeServer) adblockFilter() *adblockFilter {
	s.cfgMu.RLock()
	defer s.cfgMu.RUnlock()
	return s.adblock
}

// adblockCheck — проверка адресата до net.Dial с инкрементом метрики
// vsm_adblock_blocked_total. Потокобезопасно.
func (s *EdgeServer) adblockCheck(host string) bool {
	f := s.adblockFilter()
	if f == nil {
		return false
	}
	if f.Blocked(host) {
		s.adblockBlocked.Add(1)
		return true
	}
	return false
}

// AdblockBlockedTotal — счётчик блокировок (Prometheus/панель).
func (s *EdgeServer) AdblockBlockedTotal() int64 {
	return s.adblockBlocked.Load()
}

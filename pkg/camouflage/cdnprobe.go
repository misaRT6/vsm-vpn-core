package camouflage

// CDN Probe API (VSM v5) — измерительный слой для CLI `vsm-client probe`.
//
// ProbeCDN прогоняет N браузерных GET к активному CDN движка через штатный
// uTLS/fhttp-стек (тот же, что у туннеля): RTT каждого запроса, согласованную
// версию HTTP (H2/H1), анонс HTTP/3 через Alt-Svc и заголовки кэша
// (Age/X-Cache/CF-Cache-Status/Cache-Control) — детект «утечек кэширования»:
// закэшированные ответы искажают RTT и маскируют нестабильность packet-up.
//
// RankCDNProbes — чистая функция ранжирования: стабильность → RTT → бонусы
// H2/H3. Порядок детерминирован (stable sort по score, потом URL).

import (
	"context"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"time"
)

// CDNProbeResult — результат пробы одного CDN-эндпоинта.
type CDNProbeResult struct {
	URL string `json:"url"`

	OK        int     `json:"ok"`
	Errors    int     `json:"errors"`
	Stability float64 `json:"stability"` // OK / attempts [0..1]

	RTTmsAvg int64 `json:"rttMsAvg"`
	RTTmsMin int64 `json:"rttMsMin"`
	RTTmsMax int64 `json:"rttMsMax"`

	Proto        string `json:"proto"` // "h2" | "http/1.1" | "http/3"
	H2           bool   `json:"h2"`
	H3Advertised bool   `json:"h3Advertised"` // Alt-Svc: h3=... в ответе

	// CacheHeaders — «утечки кэширования»: что CDN отдаёт про свой кэш.
	CacheHeaders map[string]string `json:"cacheHeaders,omitempty"`
	CacheHit     bool              `json:"cacheHit"`
	Score        float64           `json:"score"`
}

// probeCacheHeaders — заголовки CDN-кэша, собранные пробой.
var probeCacheHeaders = []string{"Age", "X-Cache", "X-Cache-Hits", "CF-Cache-Status", "Cache-Control", "X-Vercel-Cache", "X-Served-By"}

// cdnCacheHit — детект закэшированного ответа по любому из маркеров.
func cdnCacheHit(h http.Header) bool {
	if h.Get("Age") != "" && h.Get("Age") != "0" {
		return true
	}
	for _, k := range []string{"X-Cache", "CF-Cache-Status", "X-Vercel-Cache", "X-Served-By"} {
		v := h.Get(k)
		if v == "" {
			continue
		}
		switch k {
		case "X-Cache":
			if v == "Hit" || v == "hit" {
				return true
			}
		case "CF-Cache-Status", "X-Vercel-Cache":
			if v == "HIT" {
				return true
			}
		case "X-Served-By":
			if v == "cache-hit" {
				return true
			}
		}
	}
	return false
}

// ProbeCDN — N проб активного CDN движка (GET / с Cache-Control: no-cache).
// Ошибка возвращается, только если все попытки провалились.
func (e *BrowserEngine) ProbeCDN(ctx context.Context, attempts int) (*CDNProbeResult, error) {
	if attempts <= 0 {
		attempts = 3
	}
	res := &CDNProbeResult{URL: e.ActiveCDN(), CacheHeaders: map[string]string{}}
	for i := 0; i < attempts; i++ {
		if ctx.Err() != nil {
			break
		}
		reqCtx, cancel := context.WithTimeout(ctx, 12*time.Second)
		r, err := e.probeOnce(reqCtx)
		cancel()
		if err != nil {
			res.Errors++
			continue
		}
		res.OK++
		res.RTTmsAvg += r.rttMs
		if res.RTTmsMin == 0 || r.rttMs < res.RTTmsMin {
			res.RTTmsMin = r.rttMs
		}
		if r.rttMs > res.RTTmsMax {
			res.RTTmsMax = r.rttMs
		}
		res.Proto = r.proto
		res.H2 = r.proto == "h2"
		res.H3Advertised = res.H3Advertised || r.h3Advertised
		res.CacheHit = res.CacheHit || r.cacheHit
		for k, v := range r.cacheHeaders {
			if v != "" {
				res.CacheHeaders[k] = v
			}
		}
	}
	res.Stability = float64(res.OK) / float64(attempts)
	if res.OK > 0 {
		res.RTTmsAvg /= int64(res.OK)
	}
	res.Score = CDNProbeScore(*res)
	if res.OK == 0 {
		if ctx.Err() != nil {
			return res, ctx.Err()
		}
		return res, fmt.Errorf("все %d проб %s провалились", attempts, res.URL)
	}
	return res, nil
}

// probeOnceResult — одна проба.
type probeOnceResult struct {
	rttMs        int64
	proto        string
	h3Advertised bool
	cacheHit     bool
	cacheHeaders map[string]string
}

// probeOnce — одиночный браузерный GET / с замером RTT и кэш-заголовков.
func (e *BrowserEngine) probeOnce(ctx context.Context) (*probeOnceResult, error) {
	fullURL := e.base().String() + "/"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, fullURL, nil)
	if err != nil {
		return nil, err
	}
	lang := e.cfg.Profile.AcceptLanguage
	if lang == "" {
		lang = "ru-RU,ru;q=0.9,en-US;q=0.8,en;q=0.7"
	}
	req.Header.Set("User-Agent", e.cfg.UserAgent)
	req.Header.Set("Accept", e.fp.accept)
	req.Header.Set("Accept-Encoding", e.fp.acceptEncoding)
	req.Header.Set("Accept-Language", lang)
	if e.fp.secCHUA != "" {
		req.Header.Set("Sec-CH-UA", e.fp.secCHUA)
		req.Header.Set("Sec-CH-UA-Mobile", "?0")
		req.Header.Set("Sec-CH-UA-Platform", `"Windows"`)
	}
	if e.fp.sendSecFetch {
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		req.Header.Set("Sec-Fetch-Mode", "cors")
		req.Header.Set("Sec-Fetch-Dest", "empty")
	}
	// no-cache: как reload в браузере — CDN не отдаёт stale-копию, RTT честный.
	req.Header.Set("Cache-Control", "no-cache")
	e.applyHostHeader(req)

	start := time.Now()
	resp, err := e.httpClient.Do(req)
	rtt := time.Since(start)
	if err != nil {
		e.reportCDNHealth(err, 0, rtt)
		return nil, err
	}
	defer resp.Body.Close()
	e.reportCDNHealth(nil, resp.StatusCode, rtt)

	out := &probeOnceResult{
		rttMs:        rtt.Milliseconds(),
		cacheHit:     cdnCacheHit(resp.Header),
		cacheHeaders: map[string]string{},
	}
	switch resp.ProtoMajor {
	case 2:
		out.proto = "h2"
	case 3:
		out.proto = "http/3"
	default:
		out.proto = "http/1.1"
	}
	out.h3Advertised = e.h3 != nil && e.h3.advertised.Load()
	for _, k := range probeCacheHeaders {
		if v := resp.Header.Get(k); v != "" {
			out.cacheHeaders[k] = v
		}
	}
	return out, nil
}

// CDNProbeScore — чистая функция скоринга для ранжирования:
// стабильность (вес 100) − средний RTT/10 + бонусы H2 (+10)/H3 (+5) −
// штраф за «утечку кэша» (−2: закэшированный ответ искажает RTT-картину).
func CDNProbeScore(r CDNProbeResult) float64 {
	score := r.Stability*100 - float64(r.RTTmsAvg)/10
	if r.H2 {
		score += 10
	}
	if r.H3Advertised {
		score += 5
	}
	if r.CacheHit {
		score -= 2
	}
	return score
}

// RankCDNProbes — стабильная сортировка по убыванию score (ties — по URL).
func RankCDNProbes(results []CDNProbeResult) []CDNProbeResult {
	out := append([]CDNProbeResult(nil), results...)
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Score != out[j].Score {
			return out[i].Score > out[j].Score
		}
		return out[i].URL < out[j].URL
	})
	return out
}

// FormatCDNProbes — текстовая ранжированная таблица для CLI.
func FormatCDNProbes(results []CDNProbeResult) string {
	ranked := RankCDNProbes(results)
	var sb strings.Builder
	sb.WriteString("  CDN-эндпоинты (лучший — первый):\n\n")
	sb.WriteString("  #  RTT avg/min/max     H2    H3(alt-svc)  Стаб.  Кэш    URL\n")
	for i, r := range ranked {
		cacheMark := "-"
		if r.CacheHit {
			cacheMark = "HIT!"
		}
		h3 := "no"
		if r.H3Advertised {
			h3 = "yes"
		}
		fmt.Fprintf(&sb, "  %d  %5d/%5d/%5d ms  %-5v  %-11v %.0f%%    %-4s   %s\n",
			i+1, r.RTTmsAvg, r.RTTmsMin, r.RTTmsMax, r.H2, h3,
			r.Stability*100, cacheMark, r.URL)
	}
	return sb.String()
}

package camouflage

// Вероятностный Марковский обход сайта-приманки по внешнему JSON-пресету.
// Выполняется на том же Chrome 133 fhttp-транспорте с общим CookieJar, что и
// остальные декой-запросы — отдельного TLS/HTTP стека не создаёт.

import (
	"context"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// maxAssetsPerPresetVisit — потолок ассетов за один визит страницы.
const maxAssetsPerPresetVisit = 6

// activePreset возвращает валидированный пресет движка (nil = встроенный профиль).
func (e *BrowserEngine) activePreset() *CamouflagePreset {
	return e.preset
}

// Параметры анти-DPI-джиттера ассетов пресет-обхода (тесты зажимают до 0–1 мс).
var presetAssetJitterMinMs, presetAssetJitterMaxMs = 35, 160

// emulatePresetWalk выполняет Марковский обход и возвращает SessionContext,
// совместимый с последующим подъёмом туннеля (DialWSS/DialXHTTP).
func (e *BrowserEngine) emulatePresetWalk(ctx context.Context, p *CamouflagePreset) (*SessionContext, error) {
	base := e.base()
	origin := base.Scheme + "://" + base.Host

	maxSteps, exitPct, pauseMinMs, pauseMaxMs := p.WalkBudget()

	entry := pickWeightedName(p.EntryWeights)
	if entry == "" {
		return nil, fmt.Errorf("preset: no valid entry (weights sum is zero)")
	}

	sess := &SessionContext{
		ServerTimeMs: time.Now().UnixMilli(),
		visitedSet:   map[string]bool{},
	}

	current := entry
	for step := 0; step < maxSteps; step++ {
		page, ok := p.Pages[current]
		if !ok {
			// Validate() отсекает битые ссылки, но обход не должен падать никогда.
			break
		}
		if step == 0 {
			sess.firstPage = current
		}
		sess.visitedSet[current] = true
		sess.stepsWalked = step + 1

		refererPath := page.URL
		body, _, err := e.doPageNavigate(ctx, page.URL, sess.Referer)
		if err != nil {
			// Сайт-приманка недоступен — фоллбэк на встроенный профиль в этом визите.
			return nil, fmt.Errorf("preset: page %s unreachable: %w", page.URL, err)
		}

		// Случайный взвешенный поднабор ассетов страницы.
		chosen := pickWeightedAssetSubset(page.Assets, maxAssetsPerPresetVisit)
		for _, a := range chosen {
			if ctx.Err() != nil {
				break
			}
			SleepJitter(ctx, presetAssetJitterMinMs, presetAssetJitterMaxMs)
			assetRef := sess.Referer
			if assetRef == "" {
				assetRef = origin + refererPath
			}
			_, _, _ = e.doBrowserGET(ctx, a.Path, assetRef)
			sess.assetsFetched = append(sess.assetsFetched, a.Path)
		}

		// on_load API-вызовы с header_sets и вероятностным срабатыванием.
		for _, call := range page.OnLoad {
			if ctx.Err() != nil {
				break
			}
			if call.ProbabilityPct > 0 && randRange(1, 100) > call.ProbabilityPct {
				continue
			}
			e.doPresetAPICall(ctx, p, call, origin, refererPath)
		}

		sess.VisitedPage = page.URL
		sess.Referer = origin + page.URL
		_ = body

		// Пауза «человека» перед следующим шагом.
		if step < maxSteps-1 {
			if !SleepJitter(ctx, pauseMinMs, pauseMaxMs) {
				break
			}
			if exitPct > 0 && randRange(1, 100) <= exitPct {
				break
			}
		}

		// Переход по взвешенному Марковскому графу (анти-цикл: шагов не больше maxSteps).
		next := ""
		if s := p.VisitorSession; s != nil {
			next = pickWeightedName(s.Transitions[current])
		}
		if next == "" {
			break
		}
		current = next
	}

	sess.Channel = slugFromPath(sess.VisitedPage)
	sess.SegmentURLs = sess.assetsFetched
	if len(sess.assetsFetched) > 0 {
		sess.ThumbURL = sess.assetsFetched[0]
	}
	if sess.VisitedPage == "" {
		sess.VisitedPage = "/"
		sess.Referer = origin + "/"
	}
	return sess, nil
}

// doPresetAPICall выполняет on_load вызов с подстановками header_sets.
func (e *BrowserEngine) doPresetAPICall(ctx context.Context, p *CamouflagePreset, call PresetAPICall, origin, refererPath string) {
	method := strings.ToUpper(strings.TrimSpace(call.Method))
	if method == "" {
		method = "GET"
	}
	if method != "GET" && method != "HEAD" {
		// Декой читается только GET/HEAD — POST/PUT на чужой сайт не эмулируем.
		method = "GET"
	}
	fullURL := e.base().String() + call.Path
	if len(call.Query) > 0 {
		q := url.Values{}
		for k, v := range call.Query {
			q.Set(k, applySubstitutions(v, origin, refererPath, presetLoginSlug()))
		}
		fullURL += "?" + q.Encode()
	}
	// doBrowserGET строит браузерный запрос (Accept/sec-fetch), пресетные
	// header_sets накладываются поверх через профиль — но у нас вызовы уникальны
	// на страницу, поэтому делаем лёгкий запрос тем же транспортом и jar.
	req, err := e.newPresetRequest(ctx, method, fullURL, origin, refererPath)
	if err != nil {
		return
	}
	hs := call.HeaderSet
	if hs == "" {
		hs = "default"
	}
	if set, ok := p.HeaderSets[hs]; ok {
		for k, v := range set {
			if isForbiddenPresetHeader(k) {
				continue
			}
			req.Header.Set(k, applySubstitutions(v, origin, refererPath, presetLoginSlug()))
		}
	}
	resp, derr := e.doDecoy(req)
	if derr != nil {
		return
	}
	defer resp.Body.Close()
	_, _ = readDecodedBody(resp, 256*1024)
}

// presetLoginSlug — случайный «логин» для подстановок {login} в header_sets.
func presetLoginSlug() string {
	const chars = "abcdefghijklmnopqrstuvwxyz0123456789"
	n := randRange(6, 12)
	b := make([]byte, n)
	for i := range b {
		b[i] = chars[randRange(0, len(chars)-1)]
	}
	return string(b)
}

// newPresetRequest — браузерный запрос (те же заголовки, что у doBrowserGET)
// с настраиваемым методом — базис для on_load API-вызовов пресета.
func (e *BrowserEngine) newPresetRequest(ctx context.Context, method, fullURL, origin, refererPath string) (*http.Request, error) {
	req, err := http.NewRequestWithContext(ctx, method, fullURL, nil)
	if err != nil {
		return nil, err
	}
	lang := e.cfg.Profile.AcceptLanguage
	if lang == "" {
		lang = "ru-RU,ru;q=0.9,en-US;q=0.8,en;q=0.7"
	}
	req.Header.Set("User-Agent", e.cfg.UserAgent)
	req.Header.Set("Accept", "application/json, text/plain, */*")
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
	req.Header.Set("Origin", origin)
	if refererPath != "" {
		req.Header.Set("Referer", origin+refererPath)
	}
	for k, v := range e.cfg.Profile.CustomHeaders {
		if k != "" && !strings.HasPrefix(strings.ToLower(k), "x-vpn") {
			req.Header.Set(k, v)
		}
	}
	return req, nil
}

// LoadPresetForClient — точка входа клиента: грузит пресет и при любой ошибке
// мягко возвращается к встроенному профилю (лог один раз).
func LoadPresetForClient(inlineJSON, filePath string) *CamouflagePreset {
	p, err := LoadCamouflagePreset(inlineJSON, filePath)
	if err != nil {
		if inlineJSON == "" && filePath == "" {
			return nil
		}
		log.Printf("[vsm-camo] пресет камуфляжа не загружен (%v) — используется встроенный профиль", err)
		return nil
	}
	if p != nil {
		log.Printf("[vsm-camo] загружен пресет камуфляжа (pages=%d, entries=%d)", len(p.Pages), len(p.EntryWeights))
	}
	return p
}

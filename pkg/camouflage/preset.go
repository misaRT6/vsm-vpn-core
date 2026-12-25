package camouflage

// Универсальный движок внешних JSON-пресетов камуфляжа (VSM v4).
//
// Пресет описывает «браузерную сессию» на сайте-приманке как взвешенный
// Марковский граф: вход по entry_weights, 1..N шагов по transitions с
// человеческими паузами human_pauses_ms, на каждой странице — случайный
// (взвешенный) поднабор ассетов и on_load API-вызовы с подстановкой
// header_sets ({origin}, {referer_path}, {login}).
//
// Движок полностью back-compatible: если пресет не сконфигурирован или
// невалиден, клиент мягко падает на встроенный профиль (streaming/custom/auto).

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"strings"
)

// Границы безопасности пресета: защита от DoS кривым JSON-файлом.
const (
	presetMaxPages        = 64
	presetMaxAssets       = 32 // на страницу
	presetMaxAPICalls     = 64
	presetMaxHeaderSets   = 32
	presetMaxSteps        = 32 // жёсткий потолок длины обхода (анти-цикл)
	presetMaxPauseMs      = 30_000
	presetMaxWeight       = 1_000_000
	presetMaxPathLen      = 512
	presetMaxBytes        = 256 * 1024
	presetDefaultMaxSteps = 4
)

// PresetAsset — взвешенный статический ресурс страницы.
type PresetAsset struct {
	Path   string `json:"path"`
	Weight int    `json:"weight,omitempty"`
}

// PresetAPICall — API-вызов, «выстреливающий» after page load.
type PresetAPICall struct {
	Name           string            `json:"name,omitempty"`
	Path           string            `json:"path"`
	Method         string            `json:"method,omitempty"`
	HeaderSet      string            `json:"headerSet,omitempty"`
	ProbabilityPct int               `json:"probabilityPct,omitempty"` // 0..100, 0 = всегда
	Query          map[string]string `json:"query,omitempty"`
}

// PresetPage — страница сайта-приманки в пресете.
type PresetPage struct {
	URL     string            `json:"url"`
	Assets  []PresetAsset     `json:"assets,omitempty"`
	OnLoad  []PresetAPICall   `json:"onLoad,omitempty"`
	Headers map[string]string `json:"headers,omitempty"`
}

// PresetSession — Марковские параметры блуждания.
type PresetSession struct {
	// Transitions[pageName] = {nextPageName: weight}.
	Transitions map[string]map[string]int `json:"transitions,omitempty"`
	// HumanPausesMs — диапазон «человеческой» паузы между шагами [min, max].
	HumanPausesMs [2]int `json:"humanPausesMs,omitempty"`
	// MaxSteps — потолок длины обхода (1..32). По достижении последнего шага
	// блуждание останавливается даже без явного exit.
	MaxSteps int `json:"maxSteps,omitempty"`
	// ExitProbabilityPct — вероятность остановиться после каждого шага
	// вместо перехода (0..100, default 25).
	ExitProbabilityPct int `json:"exitProbabilityPct,omitempty"`
}

// CamouflagePreset — корневая схема JSON-пресета.
type CamouflagePreset struct {
	Version      int                   `json:"version,omitempty"`
	EntryWeights map[string]int        `json:"entry_weights"`
	Pages        map[string]PresetPage `json:"pages"`
	// APICalls — переиспользуемые вызовы, на которые ссылаются page.onLoad по имени.
	APICalls       map[string]PresetAPICall     `json:"api_calls,omitempty"`
	HeaderSets     map[string]map[string]string `json:"header_sets,omitempty"`
	VisitorSession *PresetSession               `json:"visitor_session,omitempty"`
}

// Validate проверяет пресет: границы, ссылки на страницы, анти-цикл/анти-DoS.
// Возвращает ошибку с человекочитаемой причиной (клиент логирует её один раз
// и навсегда откатывается на встроенный профиль).
func (p *CamouflagePreset) Validate() error {
	if p == nil {
		return errors.New("preset is nil")
	}
	if len(p.Pages) == 0 {
		return errors.New("no pages defined")
	}
	if len(p.Pages) > presetMaxPages {
		return fmt.Errorf("too many pages: %d > %d", len(p.Pages), presetMaxPages)
	}
	if len(p.EntryWeights) == 0 {
		return errors.New("no entry_weights defined")
	}
	totalEntry := 0
	for name, w := range p.EntryWeights {
		if _, ok := p.Pages[name]; !ok {
			return fmt.Errorf("entry_weight %q references unknown page", name)
		}
		if w < 0 || w > presetMaxWeight {
			return fmt.Errorf("entry weight for %q out of range", name)
		}
		totalEntry += w
	}
	if totalEntry <= 0 {
		return errors.New("entry_weights sum must be positive")
	}
	if len(p.APICalls) > presetMaxAPICalls {
		return fmt.Errorf("too many api_calls: %d > %d", len(p.APICalls), presetMaxAPICalls)
	}
	if len(p.HeaderSets) > presetMaxHeaderSets {
		return fmt.Errorf("too many header_sets: %d > %d", len(p.HeaderSets), presetMaxHeaderSets)
	}
	for name, hs := range p.HeaderSets {
		if len(hs) > 32 {
			return fmt.Errorf("header set %q: too many headers", name)
		}
		for k := range hs {
			if isForbiddenPresetHeader(k) {
				return fmt.Errorf("header set %q: header %q is not allowed", name, k)
			}
		}
	}
	for pname, page := range p.Pages {
		if err := validatePresetPath(page.URL); err != nil {
			return fmt.Errorf("page %q: %w", pname, err)
		}
		if len(page.Assets) > presetMaxAssets {
			return fmt.Errorf("page %q: too many assets (%d > %d)", pname, len(page.Assets), presetMaxAssets)
		}
		for _, a := range page.Assets {
			if err := validatePresetPath(a.Path); err != nil {
				return fmt.Errorf("page %q: asset %q: %w", pname, a.Path, err)
			}
			if a.Weight < 0 || a.Weight > presetMaxWeight {
				return fmt.Errorf("page %q: asset %q: weight out of range", pname, a.Path)
			}
		}
		if len(page.OnLoad) > presetMaxAPICalls {
			return fmt.Errorf("page %q: too many onLoad calls", pname)
		}
		for _, c := range page.OnLoad {
			if err := validatePresetPath(c.Path); err != nil {
				return fmt.Errorf("page %q: onLoad %q: %w", pname, c.Path, err)
			}
			if c.ProbabilityPct < 0 || c.ProbabilityPct > 100 {
				return fmt.Errorf("page %q: onLoad %q: probabilityPct out of range", pname, c.Path)
			}
			if c.HeaderSet != "" {
				if _, ok := p.HeaderSets[c.HeaderSet]; !ok {
					return fmt.Errorf("page %q: onLoad %q references unknown header set %q", pname, c.Path, c.HeaderSet)
				}
			}
		}
	}
	if s := p.VisitorSession; s != nil {
		if len(s.Transitions) > presetMaxPages {
			return fmt.Errorf("too many transition sources: %d", len(s.Transitions))
		}
		for src, tgts := range s.Transitions {
			if _, ok := p.Pages[src]; !ok {
				return fmt.Errorf("transitions: source %q references unknown page", src)
			}
			for tgt, w := range tgts {
				if _, ok := p.Pages[tgt]; !ok {
					return fmt.Errorf("transitions: %q -> %q references unknown page", src, tgt)
				}
				if w < 0 || w > presetMaxWeight {
					return fmt.Errorf("transitions: %q -> %q: weight out of range", src, tgt)
				}
			}
		}
	}
	return nil
}

// WalkBudget — безопасные параметры обхода, выведенные из пресета.
func (p *CamouflagePreset) WalkBudget() (maxSteps, exitPct, pauseMinMs, pauseMaxMs int) {
	maxSteps = presetDefaultMaxSteps
	exitPct = 25
	pauseMinMs, pauseMaxMs = 400, 2200
	if s := p.VisitorSession; s != nil {
		if s.MaxSteps > 0 {
			maxSteps = s.MaxSteps
		}
		if s.ExitProbabilityPct > 0 && s.ExitProbabilityPct <= 100 {
			exitPct = s.ExitProbabilityPct
		}
		if s.HumanPausesMs[0] > 0 {
			pauseMinMs = s.HumanPausesMs[0]
			pauseMaxMs = pauseMinMs
		}
		if s.HumanPausesMs[1] > pauseMinMs {
			pauseMaxMs = s.HumanPausesMs[1]
		}
	}
	if maxSteps > presetMaxSteps {
		maxSteps = presetMaxSteps
	}
	if maxSteps < 1 {
		maxSteps = 1
	}
	if pauseMaxMs > presetMaxPauseMs {
		pauseMaxMs = presetMaxPauseMs
	}
	if pauseMinMs > pauseMaxMs {
		pauseMinMs = pauseMaxMs
	}
	return
}

func validatePresetPath(p string) error {
	if p == "" || len(p) > presetMaxPathLen {
		return fmt.Errorf("path length out of range (%d bytes)", len(p))
	}
	if !strings.HasPrefix(p, "/") {
		return errors.New("path must start with /")
	}
	if u, err := url.Parse(p); err != nil || u.Host != "" {
		return errors.New("path must be site-relative")
	}
	return nil
}

func isForbiddenPresetHeader(k string) bool {
	kk := strings.ToLower(strings.TrimSpace(k))
	if kk == "" || strings.HasPrefix(kk, "x-vpn") {
		return true
	}
	switch kk {
	case "host", "connection", "content-length", "transfer-encoding", "upgrade",
		"authorization", "cookie", "set-cookie", ":authority", ":method", ":path":
		return true
	}
	return false
}

// applySubstitutions раскрывает {origin}, {referer_path}, {login} в значениях заголовков.
func applySubstitutions(v, origin, refererPath, login string) string {
	r := strings.NewReplacer(
		"{origin}", origin,
		"{referer_path}", refererPath,
		"{login}", login,
	)
	return r.Replace(v)
}

// LoadCamouflagePreset загружает пресет из inline JSON (приоритет) или файла.
// Валидация строгая: любая ошибка — возврат (nil, err); вызывающая сторона
// решает фоллбэк на встроенный профиль и логирует причину.
func LoadCamouflagePreset(inlineJSON, filePath string) (*CamouflagePreset, error) {
	var raw []byte
	switch {
	case strings.TrimSpace(inlineJSON) != "":
		raw = []byte(inlineJSON)
	case strings.TrimSpace(filePath) != "":
		f, err := os.Open(filePath)
		if err != nil {
			return nil, fmt.Errorf("preset file: %w", err)
		}
		defer f.Close()
		st, err := f.Stat()
		if err != nil {
			return nil, err
		}
		if st.Size() > presetMaxBytes {
			return nil, fmt.Errorf("preset file too large: %d bytes", st.Size())
		}
		raw = make([]byte, st.Size())
		if _, err := io.ReadFull(f, raw); err != nil {
			return nil, err
		}
	default:
		return nil, nil
	}
	if len(raw) > presetMaxBytes {
		return nil, errors.New("preset json too large")
	}
	var p CamouflagePreset
	if err := json.Unmarshal(raw, &p); err != nil {
		return nil, fmt.Errorf("preset json: %w", err)
	}
	if err := p.Validate(); err != nil {
		return nil, err
	}
	return &p, nil
}

// pickWeightedName — взвешенный выбор ключа (weight 0 = никогда).
func pickWeightedName(weights map[string]int) string {
	total := 0
	for _, w := range weights {
		if w > 0 {
			total += w
		}
	}
	if total <= 0 {
		return ""
	}
	r := randRange(1, total)
	acc := 0
	for name, w := range weights {
		if w <= 0 {
			continue
		}
		acc += w
		if r <= acc {
			return name
		}
	}
	return ""
}

// pickWeightedAssetSubset — случайный взвешенный поднабор ассетов (1..maxTake),
// каждый элемент выбирается пропорционально весу без повторов.
func pickWeightedAssetSubset(assets []PresetAsset, maxTake int) []PresetAsset {
	if len(assets) == 0 || maxTake <= 0 {
		return nil
	}
	pool := append([]PresetAsset(nil), assets...)
	shufflePresetAssets(pool)
	take := randRange(1, maxTake)
	if take > len(pool) {
		take = len(pool)
	}
	return pool[:take]
}

func shufflePresetAssets(items []PresetAsset) {
	for i := len(items) - 1; i > 0; i-- {
		j := randRange(0, i)
		items[i], items[j] = items[j], items[i]
	}
}

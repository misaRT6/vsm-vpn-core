package camouflage

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
)

var (
	reTitle  = regexp.MustCompile(`(?is)<title[^>]*>(.*?)</title>`)
	reHref   = regexp.MustCompile(`(?i)\bhref\s*=\s*["']([^"'#]+)["']`)
	reSrc    = regexp.MustCompile(`(?i)\bsrc\s*=\s*["']([^"'#]+)["']`)
)

// SiteProbeResult содержит результаты автоматического анализа сайта-приманки для Camouflage Studio.
type SiteProbeResult struct {
	TargetURL     string   `json:"targetUrl"`
	StatusCode    int      `json:"statusCode"`
	LatencyMs     int64    `json:"latencyMs"`
	Title         string   `json:"title"`
	ServerHeader  string   `json:"serverHeader"`
	ContentType   string   `json:"contentType"`
	Pages         []string `json:"pages"`
	Assets        []string `json:"assets"`
	SuggestedWS   string   `json:"suggestedWs"`
}

// ExtractSiteLinks парсит HTML и возвращает уникальные same-origin страницы и статические ассеты.
func ExtractSiteLinks(htmlBody string, base *url.URL) (pages []string, assets []string) {
	seenPage := map[string]struct{}{"/": {}}
	seenAsset := map[string]struct{}{}
	pages = append(pages, "/")

	classify := func(raw string, isSrc bool) {
		raw = strings.TrimSpace(raw)
		if raw == "" || strings.HasPrefix(raw, "javascript:") || strings.HasPrefix(raw, "mailto:") || strings.HasPrefix(raw, "data:") || strings.HasPrefix(raw, "tel:") {
			return
		}
		u, err := url.Parse(raw)
		if err != nil {
			return
		}
		if u.IsAbs() {
			if base == nil || !strings.EqualFold(u.Host, base.Host) {
				return
			}
		}
		rel := u.Path
		if rel == "" {
			rel = "/"
		}
		if !strings.HasPrefix(rel, "/") {
			rel = "/" + rel
		}
		if u.RawQuery != "" && len(u.RawQuery) < 80 {
			rel += "?" + u.RawQuery
		}
		lower := strings.ToLower(u.Path)
		isAsset := isSrc ||
			strings.HasSuffix(lower, ".css") ||
			strings.HasSuffix(lower, ".js") ||
			strings.HasSuffix(lower, ".mjs") ||
			strings.HasSuffix(lower, ".png") ||
			strings.HasSuffix(lower, ".jpg") ||
			strings.HasSuffix(lower, ".jpeg") ||
			strings.HasSuffix(lower, ".webp") ||
			strings.HasSuffix(lower, ".svg") ||
			strings.HasSuffix(lower, ".ico") ||
			strings.HasSuffix(lower, ".woff2") ||
			strings.HasSuffix(lower, ".woff")

		if isAsset {
			if _, ok := seenAsset[rel]; !ok && len(assets) < 40 {
				seenAsset[rel] = struct{}{}
				assets = append(assets, rel)
			}
		} else {
			if _, ok := seenPage[rel]; !ok && len(pages) < 40 {
				seenPage[rel] = struct{}{}
				pages = append(pages, rel)
			}
		}
	}

	for _, m := range reHref.FindAllStringSubmatch(htmlBody, 200) {
		if len(m) > 1 {
			classify(m[1], false)
		}
	}
	for _, m := range reSrc.FindAllStringSubmatch(htmlBody, 200) {
		if len(m) > 1 {
			classify(m[1], true)
		}
	}
	return pages, assets
}

// ProbeDecoySite подключается к указанному сайту-приманке и извлекает реальные страницы и ассеты.
func ProbeDecoySite(ctx context.Context, targetURL string, insecureSkipVerify bool) (*SiteProbeResult, error) {
	u, err := url.Parse(strings.TrimSpace(targetURL))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, fmt.Errorf("invalid target URL: %q", targetURL)
	}
	client := &http.Client{
		Timeout: 10 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				InsecureSkipVerify: insecureSkipVerify,
				MinVersion:         tls.VersionTLS12,
			},
		},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", DefaultUA)
	req.Header.Set("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8")
	req.Header.Set("Accept-Language", "en-US,en;q=0.9,ru;q=0.8")

	start := time.Now()
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	bodyBytes, err := io.ReadAll(io.LimitReader(resp.Body, 1024*1024))
	if err != nil {
		return nil, err
	}
	html := string(bodyBytes)

	title := ""
	if m := reTitle.FindStringSubmatch(html); len(m) > 1 {
		title = strings.TrimSpace(strings.Join(strings.Fields(m[1]), " "))
	}
	pages, assets := ExtractSiteLinks(html, u)

	return &SiteProbeResult{
		TargetURL:    u.String(),
		StatusCode:   resp.StatusCode,
		LatencyMs:    time.Since(start).Milliseconds(),
		Title:        title,
		ServerHeader: resp.Header.Get("Server"),
		ContentType:  resp.Header.Get("Content-Type"),
		Pages:        pages,
		Assets:       assets,
		SuggestedWS:  "/ws/events",
	}, nil
}

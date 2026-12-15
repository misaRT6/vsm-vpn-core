package camouflage

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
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

var (
	_, probeCGNAT, _  = net.ParseCIDR("100.64.0.0/10")
	_, probeThisNet, _ = net.ParseCIDR("0.0.0.0/8")
	_, probeIETF, _   = net.ParseCIDR("192.0.0.0/24")
	_, probeBench, _  = net.ParseCIDR("198.18.0.0/15")
)

func isProbePrivateIP(ip net.IP) bool {
	if ip == nil {
		return true
	}
	if ip4 := ip.To4(); ip4 != nil {
		ip = ip4
	}
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified() {
		return true
	}
	for _, n := range []*net.IPNet{probeCGNAT, probeThisNet, probeIETF, probeBench} {
		if n != nil && n.Contains(ip) {
			return true
		}
	}
	return false
}

// ProbeDecoySite подключается к указанному сайту-приманке (с защитой от SSRF) и извлекает реальные страницы и ассеты.
func ProbeDecoySite(ctx context.Context, targetURL string, insecureSkipVerify bool) (*SiteProbeResult, error) {
	u, err := url.Parse(strings.TrimSpace(targetURL))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, fmt.Errorf("invalid target URL: %q", targetURL)
	}
	dialer := &net.Dialer{Timeout: 8 * time.Second}
	tr := &http.Transport{
		TLSClientConfig: &tls.Config{
			InsecureSkipVerify: insecureSkipVerify,
			MinVersion:         tls.VersionTLS12,
		},
		DialContext: func(dCtx context.Context, network, addr string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			if ip := net.ParseIP(host); ip != nil {
				if isProbePrivateIP(ip) {
					return nil, fmt.Errorf("blocked private target IP: %s", host)
				}
				return dialer.DialContext(dCtx, network, net.JoinHostPort(ip.String(), port))
			}
			addrs, err := net.DefaultResolver.LookupIPAddr(dCtx, host)
			if err != nil || len(addrs) == 0 {
				return nil, fmt.Errorf("dns lookup failed for %s", host)
			}
			for _, a := range addrs {
				if !isProbePrivateIP(a.IP) {
					return dialer.DialContext(dCtx, network, net.JoinHostPort(a.IP.String(), port))
				}
			}
			return nil, fmt.Errorf("blocked private resolved host: %s", host)
		},
	}
	defer tr.CloseIdleConnections()

	client := &http.Client{
		Timeout:   10 * time.Second,
		Transport: tr,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 5 {
				return fmt.Errorf("too many redirects")
			}
			if req.URL.Scheme != "http" && req.URL.Scheme != "https" {
				return fmt.Errorf("blocked redirect scheme: %s", req.URL.Scheme)
			}
			return nil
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

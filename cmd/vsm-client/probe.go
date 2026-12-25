package main

// CLI `vsm-client probe` (VSM v5) — диагностика CDN-эндпоинтов.
//
//   vsm-client probe -config client.json
//   vsm-client probe -urls "https://cdn1.example.com,https://cdn2.example.com" -count 3
//
// Для каждого CDN через штатный uTLS/fhttp-стек (как у туннеля):
//   - RTT каждого браузерного GET / (avg/min/max);
//   - согласованная версия HTTP (H2 по ALPN/ProtoMajor, H3 по Alt-Svc);
//   - «утечки кэширования»: Age / X-Cache / CF-Cache-Status / Cache-Control;
//   - стабильность packet-up: серия независимых запросов без обрывов
//     (успешность + разброс RTT) — буферизирующие CDN (Яндекс CDN,
//     CDNvideo, TurboFlair, cdnnow!, Cloudflare) режут/кэшируют серии.
//
// Результат — ранжированная таблица (лучший CDN первый).

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"os"
	"strings"
	"time"

	"vsm-core/pkg/camouflage"
	"vsm-core/pkg/vsm"
)

// runProbe — точка входа сабкоманды probe (os.Args[2:]).
func runProbe(args []string) {
	fs := flag.NewFlagSet("probe", flag.ContinueOnError)
	cfgPath := fs.String("config", "client.json", "Path to client config JSON")
	urlsFlag := fs.String("urls", "", "Comma-separated CDN URLs (overrides config baseUrl)")
	count := fs.Int("count", 3, "Probe attempts per CDN")
	insecure := fs.Bool("insecure", false, "Skip TLS verification")
	if err := fs.Parse(args); err != nil {
		os.Exit(2)
	}

	urls := probeTargetURLs(*cfgPath, *urlsFlag)
	if len(urls) == 0 {
		fmt.Fprintln(os.Stderr, "probe: нет целей — укажите -urls или -config с baseUrl")
		os.Exit(2)
	}

	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(len(urls)**count+1)*15*time.Second)
	defer cancel()

	results := make([]camouflage.CDNProbeResult, 0, len(urls))
	for _, rawURL := range urls {
		fmt.Printf("Пробуем %s ...\n", rawURL)
		res, err := probeOneCDN(ctx, rawURL, *count, *insecure)
		if err != nil {
			log.Printf("[probe] %s: %v", rawURL, err)
		}
		if res != nil {
			results = append(results, *res)
		}
	}
	if len(results) == 0 {
		fmt.Fprintln(os.Stderr, "probe: ни один CDN не ответил")
		os.Exit(1)
	}

	fmt.Println()
	fmt.Println(camouflage.FormatCDNProbes(results))
	printCacheLeaks(results)
}

// probeTargetURLs — список целей: -urls (приоритет) или baseUrl+fallbackBaseUrls из конфига.
func probeTargetURLs(cfgPath, urlsFlag string) []string {
	var urls []string
	if urls := splitCDNURLs(urlsFlag); len(urls) > 0 {
		return urls
	}
	raw, err := os.ReadFile(cfgPath)
	if err != nil {
		log.Printf("[probe] cannot read config %s: %v", cfgPath, err)
		return nil
	}
	var cfg vsm.ClientConfig
	if err := json.Unmarshal(raw, &cfg); err != nil {
		log.Printf("[probe] bad config json: %v", err)
		return nil
	}
	if cfg.Camouflage.BaseURL != "" {
		urls = append(urls, cfg.Camouflage.BaseURL)
	}
	urls = append(urls, cfg.Camouflage.FallbackBaseURLs...)
	return dedupeURLs(urls)
}

// splitCDNURLs — разбор списка URL из флага (запятая/пробел, без пустых).
func splitCDNURLs(s string) []string {
	out := []string{}
	for _, part := range strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ' ' || r == '\n' || r == '\t' }) {
		if p := strings.TrimSpace(part); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// dedupeURLs убирает дубликаты с сохранением порядка.
func dedupeURLs(urls []string) []string {
	seen := map[string]bool{}
	out := []string{}
	for _, u := range urls {
		u = strings.TrimRight(strings.TrimSpace(u), "/")
		if u == "" || seen[u] {
			continue
		}
		seen[u] = true
		out = append(out, u)
	}
	return out
}

// probeOneCDN — изолированный движок декоя на один CDN и N проб.
func probeOneCDN(ctx context.Context, rawURL string, attempts int, insecure bool) (*camouflage.CDNProbeResult, error) {
	eng, err := camouflage.NewBrowserEngine(camouflage.Config{
		BaseURL:             rawURL,
		HandshakeTimeoutSec: 12,
		InsecureSkipVerify:  insecure,
	})
	if err != nil {
		return nil, err
	}
	return eng.ProbeCDN(ctx, attempts)
}

// printCacheLeaks — сводка «утечек кэширования» по всем CDN.
func printCacheLeaks(results []camouflage.CDNProbeResult) {
	any := false
	fmt.Println("  Утечки кэширования:")
	for _, r := range results {
		var kvs []string
		for k, v := range r.CacheHeaders {
			kvs = append(kvs, k+"="+v)
		}
		if len(kvs) == 0 {
			kvs = append(kvs, "(нет заголовков кэша)")
		}
		fmt.Printf("    %s: %s\n", r.URL, strings.Join(kvs, ", "))
		if r.CacheHit {
			any = true
		}
	}
	if !any {
		fmt.Println("    закэшированных ответов не обнаружено (RTT честный)")
	}
}

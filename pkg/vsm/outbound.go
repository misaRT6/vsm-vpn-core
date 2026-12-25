package vsm

// Server-Side Domain Outbound Routing (VSM v5).
//
// outboundRules: [{domains: [...], proxy: "socks5://127.0.0.1:40000"}] —
// исходящие TCP-соединения к перечисленным доменам уходят через указанный
// SOCKS5-прокси (например, локальный WARP-socks для геоблоков), остальные —
// напрямую. SSRF-защита сохраняется полностью: resolveSafeIP проверяет
// адресата ДО передачи в прокси, приватные диапазоны и blocked-CIDRs режутся
// как раньше; приватный адрес самого SOCKS5-прокси разрешён всегда — это
// доверенная инфраструктура оператора, а не адресат пользователя.
//
// Формат proxy: "socks5://host:port" (без аутентификации; с аутентификацией —
// socks5://user:pass@host:port). Пустой/битый proxy в правиле — правило
// пропускается при загрузке (ошибка в лог сервера).

import (
	"context"
	"fmt"
	"net"
	"net/url"
	"strings"

	"golang.org/x/net/proxy"
)

// OutboundRule — правило маршрутизации: домены -> SOCKS5-прокси.
type OutboundRule struct {
	Domains []string `json:"domains"`
	Proxy   string   `json:"proxy"`
}

// outboundRouter — иммутабельный (после загрузки) набор правил.
// Lookup — точное совпадение домена или суффикс ".domain" (поддомены).
type outboundRouter struct {
	rules []compiledOutboundRule
}

type compiledOutboundRule struct {
	domains map[string]struct{}
	dialer  proxy.Dialer
	proxy   string
}

// compileOutboundRouter собирает роутер из конфига; битые правила пропускаются
// с ошибкой в лог (сервер не падает из-за одной опечатки в proxy URL).
func compileOutboundRouter(rules []OutboundRule, logf func(format string, args ...any)) *outboundRouter {
	if len(rules) == 0 {
		return nil
	}
	out := &outboundRouter{}
	for i, r := range rules {
		u, err := url.Parse(strings.TrimSpace(r.Proxy))
		if err != nil || u.Host == "" || (u.Scheme != "" && u.Scheme != "socks5" && u.Scheme != "socks5h") {
			if logf != nil {
				logf("outbound rule #%d: bad proxy %q, rule skipped", i+1, r.Proxy)
			}
			continue
		}
		var auth *proxy.Auth
		if u.User != nil {
			pass, _ := u.User.Password()
			auth = &proxy.Auth{User: u.User.Username(), Password: pass}
		}
		dialer, err := proxy.SOCKS5("tcp", u.Host, auth, proxy.Direct)
		if err != nil {
			if logf != nil {
				logf("outbound rule #%d: socks5 dialer: %v, rule skipped", i+1, err)
			}
			continue
		}
		domains := make(map[string]struct{}, len(r.Domains))
		for _, d := range r.Domains {
			d = strings.ToLower(strings.TrimSpace(d))
			d = strings.TrimPrefix(d, "*.")
			if d != "" {
				domains[d] = struct{}{}
			}
		}
		if len(domains) == 0 {
			continue
		}
		out.rules = append(out.rules, compiledOutboundRule{domains: domains, dialer: dialer, proxy: r.Proxy})
	}
	if len(out.rules) == 0 {
		return nil
	}
	return out
}

// match — домен попадает под правило? Точное совпадение или поддомен.
// Число итераций = число меток домена (константа), каждая — O(1) lookup.
func (r *compiledOutboundRule) match(host string) bool {
	h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	for {
		if _, ok := r.domains[h]; ok {
			return true
		}
		dot := strings.IndexByte(h, '.')
		if dot <= 0 || dot == len(h)-1 {
			return false
		}
		h = h[dot+1:]
	}
}

// dialTarget — исходящее TCP-соединение к host:port с учётом правил.
// SSRF-проверка (resolveSafeIP) выполняется ДО прокси: в прокси уходит уже
// проверенный IP, приватные/заблокированные адресата режутся как раньше.
func (r *outboundRouter) dialTarget(ctx context.Context, host string, port uint16, ipStr string, directFallback func() (net.Conn, error)) (net.Conn, string, error) {
	if r == nil {
		conn, err := directFallback()
		return conn, "", err
	}
	for i := range r.rules {
		rule := &r.rules[i]
		if !rule.match(host) {
			continue
		}
		// В SOCKS5 уходит уже SSRF-проверенный IP (resolveSafeIP на вызываемой стороне).
		addr := net.JoinHostPort(ipStr, fmt.Sprintf("%d", port))
		if dialCtx, ok := rule.dialer.(proxy.ContextDialer); ok {
			conn, err := dialCtx.DialContext(ctx, "tcp", addr)
			return conn, rule.proxy, err
		}
		conn, err := rule.dialer.Dial("tcp", addr)
		return conn, rule.proxy, err
	}
	conn, err := directFallback()
	return conn, "", err
}

//go:build unix

package panel

// SIGHUP-обработчик (VSM v4) — только под build-тегом unix: на linux/macos
// сигнал перечитывает конфиг и TLS-сертификаты без перезапуска. На windows —
// stub в sighup_windows.go.

import (
	"os"
	"os/signal"
	"syscall"
)

// WatchSIGHUP подписывается на SIGHUP и вызывает fn на каждый сигнал.
// Возвращённая функция снимает подписку. SIGINT/SIGTERM обрабатываются
// вызывающей стороной отдельно (graceful shutdown).
func WatchSIGHUP(fn func()) (stop func()) {
	ch := make(chan os.Signal, 1)
	signal.Notify(ch, syscall.SIGHUP)
	go func() {
		for range ch {
			fn()
		}
	}()
	return func() { signal.Stop(ch) }
}

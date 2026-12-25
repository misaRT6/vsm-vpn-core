//go:build !unix

package panel

// Stub для платформ без SIGHUP (windows): reload доступен только через
// POST /api/reload панели.

// WatchSIGHUP — no-op на не-unix платформах.
func WatchSIGHUP(fn func()) (stop func()) {
	return func() {}
}

package vsm

import (
	"encoding/binary"
	"io"
	"net"
	"sync"
)

// yamux v0.1.2 serializes writes and sends each DATA header immediately
// before its body. Keep at most that header so the transport can frame
// both parts in one call. No timer or background writer is needed.
type downlinkWriter struct {
	net.Conn
	mu      sync.Mutex
	header  [12]byte
	pending bool
}

// Limit retained scratch memory, including after oversized yamux writes.
var downlinkScratch = sync.Pool{New: func() any { b := make([]byte, 0, 32<<10); return &b }}

func (d *downlinkWriter) Write(p []byte) (int, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if len(p) == 0 {
		return 0, nil
	}
	if d.pending {
		d.pending = false
		h := len(d.header)
		scratch := downlinkScratch.Get().(*[]byte)

		b := append((*scratch)[:0], d.header[:]...)
		b = append(b, p...)
		defer func() {
			clear(b)
			if cap(b) <= 132<<10 {
				*scratch = b[:0]
			}
			downlinkScratch.Put(scratch)
		}()

		n, err := d.Conn.Write(b)
		if n != len(b) && err == nil {
			err = io.ErrShortWrite
		}
		return max(0, n-h), err
	}
	// Do not defer WINDOW_UPDATE, PING, GO_AWAY or empty DATA (FIN).
	if len(p) == len(d.header) && p[0] == 0 && p[1] == 0 && binary.BigEndian.Uint32(p[8:]) > 0 {
		copy(d.header[:], p)
		d.pending = true
		return len(p), nil
	}
	n, err := d.Conn.Write(p)
	if n != len(p) && err == nil {
		err = io.ErrShortWrite
	}
	return n, err
}

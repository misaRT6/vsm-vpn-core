package vsm

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"testing"
)

type downlinkSink struct {
	net.Conn
	calls int
	buf   bytes.Buffer
	limit int
	err   error
}

func (s *downlinkSink) Write(b []byte) (int, error) {
	s.calls++
	if s.limit > 0 && len(b) > s.limit {
		b = b[:s.limit]
	}
	n, _ := s.buf.Write(b)
	return n, s.err
}
func TestPacketDownlinkFraming(t *testing.T) {
	for _, size := range []int{1, 12, 16384, 32767, 32768, 128 << 10} {
		sink := new(downlinkSink)
		w := &downlinkWriter{Conn: sink}
		h := make([]byte, 12)
		binary.BigEndian.PutUint32(h[4:], 1)
		binary.BigEndian.PutUint32(h[8:], uint32(size))
		p := bytes.Repeat([]byte{123}, size)
		want := append(bytes.Clone(h), p...)
		if n, e := w.Write(h); e != nil || n != 12 || sink.calls != 0 {
			t.Fatal(size, n, e)
		}
		clear(h)
		if n, e := w.Write(nil); n != 0 || e != nil {
			t.Fatal(n, e)
		}
		if n, e := w.Write(p); n != size || e != nil || sink.calls != 1 || !bytes.Equal(sink.buf.Bytes(), want) {
			t.Fatalf("DATA size=%d n=%d err=%v calls=%d", size, n, e, sink.calls)
		}
	}
}
func TestPacketDownlinkControl(t *testing.T) {
	sink := new(downlinkSink)
	w := &downlinkWriter{Conn: sink}
	for typ := 0; typ <= 3; typ++ {
		h := make([]byte, 12)
		h[1] = byte(typ)
		h[3] = 4
		h[11] = byte(typ)
		if n, e := w.Write(h); n != 12 || e != nil || sink.calls != typ+1 || !bytes.Equal(sink.buf.Bytes(), h) {
			t.Fatal(typ, n, e)
		}
		sink.buf.Reset()
	}
}
func TestPacketDownlinkShortWrite(t *testing.T) {
	for _, limit := range []int{1, 12, 15} {
		for _, fail := range []error{nil, io.ErrClosedPipe} {
			sink := &downlinkSink{limit: limit, err: fail}
			w := &downlinkWriter{Conn: sink}
			h := make([]byte, 12)
			h[11] = 8
			if _, e := w.Write(h); e != nil {
				t.Fatal(e)
			}
			n, e := w.Write([]byte("12345678"))
			want := fail
			if want == nil {
				want = io.ErrShortWrite
			}
			if n != max(0, limit-12) || !errors.Is(e, want) {
				t.Fatalf("limit %d got %d,%v", limit, n, e)
			}
		}
	}
}

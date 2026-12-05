package relay

import (
	"net"
	"testing"
	"time"
)

func TestIdleOr(t *testing.T) {
	for _, tc := range []struct{ v, def, want time.Duration }{
		{0, time.Minute, time.Minute}, {-1, time.Minute, 0}, {time.Second, time.Minute, time.Second},
	} {
		if got := IdleOr(tc.v, tc.def); got != tc.want {
			t.Errorf("IdleOr(%v,%v) = %v, want %v", tc.v, tc.def, got, tc.want)
		}
	}
}

// A silent decoy passthrough is cut after the idle window, not held forever.
func TestForwardToIdleCuts(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err == nil {
			defer c.Close()
			time.Sleep(5 * time.Second)
		}
	}()
	a, b := net.Pipe()
	done := make(chan struct{})
	go func() { ForwardTo(ln.Addr().String(), 150*time.Millisecond)(b); close(done) }()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("idle decoy connection was not cut")
	}
	_ = a.Close()
}

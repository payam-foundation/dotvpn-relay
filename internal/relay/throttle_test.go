package relay

import (
	"context"
	"testing"
	"time"
)

func TestLimiterWait(t *testing.T) {
	l := newLimiter(0.008) // 0.008 Mbps = 1000 bytes/sec; burst starts full
	ctx := context.Background()
	if err := l.wait(ctx, 1000); err != nil { // drain burst
		t.Fatal(err)
	}
	start := time.Now()
	if err := l.wait(ctx, 500); err != nil {
		t.Fatal(err)
	}
	if time.Since(start) < 400*time.Millisecond {
		t.Fatalf("expected rate limiting, elapsed %v", time.Since(start))
	}
}

func TestLimiterUnlimited(t *testing.T) {
	l := newLimiter(0)
	ctx := context.Background()
	start := time.Now()
	for i := 0; i < 100; i++ {
		if err := l.wait(ctx, 1<<20); err != nil {
			t.Fatal(err)
		}
	}
	if time.Since(start) > 200*time.Millisecond {
		t.Fatal("unlimited limiter should not block")
	}
}

func TestAvgSoftCap(t *testing.T) {
	b := newBandwidth(BandwidthOpts{
		IngressMbps: 1000, EgressMbps: 1000,
		AvgWindow: time.Hour, AvgCapMbps: 1, ThrottleMbps: 0.1,
	})
	now := time.Now()
	b.sample(now.Add(-time.Minute), 0, 0)
	if b.Throttled() {
		t.Fatal("throttled before any history")
	}
	b.sample(now, 10_000_000, 10_000_000) // ~2.67 Mbps over 60s
	if !b.Throttled() {
		t.Fatal("expected soft cap engaged")
	}
	for i := 1; i <= 3; i++ { // idle: the average falls and the cap lifts
		b.sample(now.Add(time.Duration(i)*time.Hour), 10_000_000, 10_000_000)
	}
	if b.Throttled() {
		t.Fatal("expected soft cap released")
	}
}

func TestSoftCapNeedsHistory(t *testing.T) {
	b := newBandwidth(BandwidthOpts{AvgWindow: time.Hour, AvgCapMbps: 1, ThrottleMbps: 0.1})
	now := time.Now()
	b.sample(now, 0, 0)
	b.sample(now.Add(2*time.Second), 100_000_000, 0) // a short burst is not an average
	if b.Throttled() {
		t.Fatal("burst under minAvgSpan engaged the soft cap")
	}
}

func TestRingBounded(t *testing.T) {
	b := newBandwidth(BandwidthOpts{AvgWindow: 10 * time.Second, AvgCapMbps: 1, ThrottleMbps: 0.1})
	now := time.Now()
	for i := 0; i < 1000; i++ {
		b.sample(now.Add(time.Duration(i)*time.Second), uint64(i), 0)
	}
	if len(b.ring) != 11 || b.n != 11 {
		t.Fatalf("ring len %d n %d, want fixed 11", len(b.ring), b.n)
	}
}

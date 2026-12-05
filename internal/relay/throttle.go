package relay

import (
	"context"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

// BandwidthOpts configure app-level splice rate limits. Zero Mbps means unlimited.
// Average soft-cap: when combined ingress+egress average over AvgWindow exceeds
// AvgCapMbps, both directions are limited to ThrottleMbps until the average falls.
type BandwidthOpts struct {
	IngressMbps  float64
	EgressMbps   float64
	AvgWindow    time.Duration
	AvgCapMbps   float64
	ThrottleMbps float64
}

// limiter is a shared token bucket (bytes per second).
type limiter struct {
	mu     sync.Mutex
	rate   float64 // bytes/sec; 0 = unlimited
	tokens float64
	burst  float64
	last   time.Time
}

func newLimiter(mbps float64) *limiter {
	if mbps <= 0 {
		return &limiter{}
	}
	bps := mbps * 1e6 / 8
	return &limiter{rate: bps, tokens: bps, burst: bps, last: time.Now()}
}

func (l *limiter) setRate(mbps float64) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if mbps <= 0 {
		l.rate = 0
		return
	}
	bps := mbps * 1e6 / 8
	l.rate = bps
	if l.burst < bps {
		l.burst = bps
	}
	if l.tokens > l.burst {
		l.tokens = l.burst
	}
}

func (l *limiter) wait(ctx context.Context, n int) error {
	if n <= 0 {
		return nil
	}
	for {
		l.mu.Lock()
		if l.rate <= 0 {
			l.mu.Unlock()
			return nil
		}
		now := time.Now()
		elapsed := now.Sub(l.last).Seconds()
		l.last = now
		l.tokens += elapsed * l.rate
		if l.tokens > l.burst {
			l.tokens = l.burst
		}
		need := float64(n)
		if l.tokens >= need {
			l.tokens -= need
			l.mu.Unlock()
			return nil
		}
		deficit := need - l.tokens
		wait := time.Duration(deficit / l.rate * float64(time.Second))
		l.mu.Unlock()
		if wait < time.Millisecond {
			wait = time.Millisecond
		}
		t := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			t.Stop()
			return ctx.Err()
		case <-t.C:
		}
	}
}

// bwTick is how often the sampler reads the relay's byte counters.
const bwTick = time.Second

// minAvgSpan is the least history the soft cap needs before it may engage, so
// the first burst after start is not mistaken for a sustained average.
const minAvgSpan = time.Minute

// Bandwidth holds the caps, the throttle state and the aggregate rates. One
// sampler goroutine (run) turns the relay's lifetime byte counters into rates
// and the rolling average; sessions only add to those counters.
type Bandwidth struct {
	ingress, egress *limiter
	cfgIngress      float64
	cfgEgress       float64
	avgWindow       time.Duration
	avgCap          float64
	throttleMbps    float64

	throttled atomic.Bool
	inRate    atomic.Uint64 // bytes/sec over the last tick, all sessions
	outRate   atomic.Uint64

	mu   sync.Mutex
	ring []bwSample // fixed ring over avgWindow, oldest at head once full
	head int
	n    int
	prev bwSample
}

type bwSample struct {
	at  time.Time
	in  uint64
	out uint64
}

func newBandwidth(o BandwidthOpts) *Bandwidth {
	b := &Bandwidth{
		ingress:      newLimiter(o.IngressMbps),
		egress:       newLimiter(o.EgressMbps),
		cfgIngress:   o.IngressMbps,
		cfgEgress:    o.EgressMbps,
		avgWindow:    o.AvgWindow,
		avgCap:       o.AvgCapMbps,
		throttleMbps: o.ThrottleMbps,
	}
	if b.softCap() {
		b.ring = make([]bwSample, int(o.AvgWindow/bwTick)+1)
	}
	return b
}

func (b *Bandwidth) softCap() bool {
	return b.avgWindow > 0 && b.avgCap > 0 && b.throttleMbps > 0
}

// enabled is true when any hard or soft cap is configured.
func (b *Bandwidth) enabled() bool {
	return b != nil && (b.cfgIngress > 0 || b.cfgEgress > 0 || b.softCap())
}

// run samples counters every bwTick until ctx ends. counters returns lifetime
// bytes toward the node (in) and toward the client (out).
func (b *Bandwidth) run(ctx context.Context, counters func() (in, out uint64)) {
	if b == nil {
		return
	}
	t := time.NewTicker(bwTick)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-t.C:
			in, out := counters()
			b.sample(now, in, out)
		}
	}
}

// sample folds one counter reading into the aggregate rates and, when a soft
// cap is set, the rolling average. Counters are monotonic.
func (b *Bandwidth) sample(now time.Time, in, out uint64) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if dt := now.Sub(b.prev.at).Seconds(); !b.prev.at.IsZero() && dt > 0 && in >= b.prev.in && out >= b.prev.out {
		b.inRate.Store(uint64(float64(in-b.prev.in) / dt))
		b.outRate.Store(uint64(float64(out-b.prev.out) / dt))
	}
	b.prev = bwSample{at: now, in: in, out: out}
	if b.ring == nil {
		return
	}
	b.ring[(b.head+b.n)%len(b.ring)] = b.prev
	if b.n < len(b.ring) {
		b.n++
	} else {
		b.head = (b.head + 1) % len(b.ring)
	}
	first := b.ring[b.head]
	span := now.Sub(first.at)
	if span < min(b.avgWindow, minAvgSpan) {
		return
	}
	mbps := float64((in-first.in)+(out-first.out)) * 8 / span.Seconds() / 1e6
	b.applyThrottle(mbps > b.avgCap)
}

func (b *Bandwidth) applyThrottle(on bool) {
	b.throttled.Store(on)
	if on {
		b.ingress.setRate(minMbps(b.cfgIngress, b.throttleMbps))
		b.egress.setRate(minMbps(b.cfgEgress, b.throttleMbps))
		return
	}
	b.ingress.setRate(b.cfgIngress)
	b.egress.setRate(b.cfgEgress)
}

func minMbps(configured, throttle float64) float64 {
	if configured <= 0 {
		return throttle
	}
	if configured < throttle {
		return configured
	}
	return throttle
}

// Throttled reports whether the rolling-average soft cap is engaged.
func (b *Bandwidth) Throttled() bool {
	return b != nil && b.throttled.Load()
}

// Rates returns approximate recent ingress/egress bytes per second.
func (b *Bandwidth) Rates() (inBps, outBps uint64) {
	if b == nil {
		return 0, 0
	}
	return b.inRate.Load(), b.outRate.Load()
}

func (b *Bandwidth) waitIn(ctx context.Context, n int) error {
	if b == nil {
		return nil
	}
	return b.ingress.wait(ctx, n)
}

func (b *Bandwidth) waitOut(ctx context.Context, n int) error {
	if b == nil {
		return nil
	}
	return b.egress.wait(ctx, n)
}

// throttledConn rate-limits Read (ingress) and Write (egress) and counts bytes.
type throttledConn struct {
	net.Conn
	bw            *Bandwidth
	read, written *atomic.Uint64
	ctx           context.Context
}

func (c *throttledConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 {
		c.read.Add(uint64(n))
		_ = c.bw.waitIn(c.ctx, n)
	}
	return n, err
}

func (c *throttledConn) Write(p []byte) (int, error) {
	if err := c.bw.waitOut(c.ctx, len(p)); err != nil {
		return 0, err
	}
	n, err := c.Conn.Write(p)
	if n > 0 {
		c.written.Add(uint64(n))
	}
	return n, err
}

var _ io.ReadWriter = (*throttledConn)(nil)

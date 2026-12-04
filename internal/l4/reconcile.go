package l4

import (
	"context"
	"log/slog"
	"net/netip"
	"time"

	"github.com/payam-foundation/dotvpn-relay/internal/sys"
)

// Resolver looks up the node's addresses.
type Resolver func(ctx context.Context, host string) ([]netip.Addr, error)

// Interval bounds. Go's resolver does not expose the record TTL, so the
// configured interval is clamped instead.
const (
	MinInterval   = 10 * time.Second
	MaxInterval   = time.Hour
	retryInterval = 5 * time.Second
)

// ClampInterval keeps a configured interval in [MinInterval, MaxInterval];
// zero means one minute.
func ClampInterval(d time.Duration) time.Duration {
	switch {
	case d == 0:
		return time.Minute
	case d < MinInterval:
		return MinInterval
	case d > MaxInterval:
		return MaxInterval
	}
	return d
}

// Reconciler keeps the kernel ruleset equal to what the target domain resolves
// to now. It re-applies only when the rendered ruleset changes, and keeps the
// last good ruleset when a lookup fails: a DNS blip must not cut traffic.
type Reconciler struct {
	Runner   sys.Runner
	Resolve  Resolver
	Base     Spec // everything but Targets
	Host     string
	Interval time.Duration
	Log      *slog.Logger
	// Applied is called after each successful apply (metrics, tests).
	Applied func(Spec)

	// fast overrides every interval in tests.
	fast time.Duration
}

// Run blocks until ctx ends, then removes the table so a stopped relay never
// leaves a half-open forwarder. A crash is covered by the unit's ExecStopPost.
func (r *Reconciler) Run(ctx context.Context) {
	log := r.Log
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	every, retry := ClampInterval(r.Interval), retryInterval
	if r.fast > 0 {
		every, retry = r.fast, r.fast
	}
	var last string
	wait := time.Duration(0)
	for {
		t := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			t.Stop()
			rctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
			if err := Remove(rctx, r.Runner, r.Base.Table); err != nil {
				log.Warn("l4 cleanup failed", "err", err)
			}
			cancel()
			return
		case <-t.C:
		}
		wait = every
		addrs, err := r.Resolve(ctx, r.Host)
		if err != nil || len(addrs) == 0 {
			log.Warn("l4 target lookup failed; keeping last ruleset", "err", err)
			if last == "" {
				wait = retry
			}
			continue
		}
		s := r.Base
		s.Targets = addrs
		text := Render(s)
		if text == last {
			continue
		}
		if err := Apply(ctx, r.Runner, s); err != nil {
			log.Warn("l4 apply failed", "err", err)
			wait = retry
			continue
		}
		last = text
		log.Info("l4 ruleset applied")
		if r.Applied != nil {
			r.Applied(s)
		}
	}
}

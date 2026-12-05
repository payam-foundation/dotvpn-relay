package l4

import (
	"context"
	"sync/atomic"
	"time"

	"github.com/payam-foundation/dotvpn-relay/internal/sys"
)

// Totals is a point-in-time view of kernel-path traffic.
type Totals struct {
	BytesIn, BytesOut uint64 // client to node, node to client
	Conntrack         int64  // host-wide tracked flows, -1 unknown
	Mbps              float64
}

// Monitor polls the table's counters so /metrics and beats read cheap atomics
// instead of shelling out. Counters restart when the table is re-applied; a drop
// is never reported as negative throughput.
type Monitor struct {
	Runner   sys.Runner
	Table    string
	Interval time.Duration // default 5s

	in, out atomic.Uint64
	ct      atomic.Int64
	mbpsX1k atomic.Int64
}

// Totals returns the latest sample.
func (m *Monitor) Totals() Totals {
	ct := m.ct.Load()
	if ct == 0 && m.in.Load() == 0 && m.out.Load() == 0 {
		ct = -1
	}
	return Totals{BytesIn: m.in.Load(), BytesOut: m.out.Load(), Conntrack: ct, Mbps: float64(m.mbpsX1k.Load()) / 1000}
}

// Run samples until ctx ends.
func (m *Monitor) Run(ctx context.Context) {
	every := m.Interval
	if every <= 0 {
		every = 5 * time.Second
	}
	t := time.NewTicker(every)
	defer t.Stop()
	var last uint64
	lastAt := time.Now()
	sample := func() {
		st, err := ReadStats(ctx, m.Runner, m.Table)
		if err != nil || !st.Present {
			return
		}
		cur := st.ToNode.Bytes + st.FromNode.Bytes
		now := time.Now()
		if dt := now.Sub(lastAt).Seconds(); dt > 0 && cur >= last {
			m.mbpsX1k.Store(int64(float64(cur-last) * 8 / dt / 1e6 * 1000))
		}
		last, lastAt = cur, now
		m.in.Store(st.ToNode.Bytes)
		m.out.Store(st.FromNode.Bytes)
		m.ct.Store(st.Conntrack)
	}
	sample()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			sample()
		}
	}
}

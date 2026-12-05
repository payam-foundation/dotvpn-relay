package main

import (
	"fmt"
	"net/http"

	"github.com/payam-foundation/dotvpn-wire/gate"
)

// snapshot is what /metrics and the beat report. The userspace relay and the
// kernel path both fill one, so the two modes share every consumer.
type snapshot struct {
	Parked, Active    int
	BytesIn, BytesOut uint64
	Sessions          uint64
	Gate              gate.State
	InBps, OutBps     uint64
	Throttled         bool
}

// source returns the current snapshot.
type source func() snapshot

// metricsHandler serves the Prometheus text format. Names derive from the
// binary name (see metricName), so a renamed install carries no project name.
func metricsHandler(src source) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		s := src()
		gauge := func(name string, format string, v any) {
			n := metricName(prog(), name)
			fmt.Fprintf(w, "# TYPE %s gauge\n%s "+format+"\n", n, n, v)
		}
		counter := func(name string, v uint64) {
			n := metricName(prog(), name)
			fmt.Fprintf(w, "# TYPE %s counter\n%s %d\n", n, n, v)
		}
		gauge("parked", "%d", s.Parked)
		gauge("active", "%d", s.Active)
		counter("bytes_in", s.BytesIn)
		counter("bytes_out", s.BytesOut)
		counter("sessions", s.Sessions)
		gauge("gate_open", "%d", b2i(s.Gate.Open))
		gauge("load", "%.3f", s.Gate.Load)
		gauge("ingress_bps", "%d", s.InBps)
		gauge("egress_bps", "%d", s.OutBps)
		gauge("bandwidth_throttled", "%d", b2i(s.Throttled))
	})
}

func b2i(b bool) int {
	if b {
		return 1
	}
	return 0
}

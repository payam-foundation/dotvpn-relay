package main

import (
	"fmt"
	"net/http"

	"github.com/payam-foundation/dotvpn-relay/internal/relay"
)

// metricsHandler serves the Prometheus text format. Names derive from the
// binary name (see metricName), so a renamed install carries no project name.
func metricsHandler(srv *relay.Server) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		gauge := func(name string, format string, v any) {
			n := metricName(prog(), name)
			fmt.Fprintf(w, "# TYPE %s gauge\n%s "+format+"\n", n, n, v)
		}
		counter := func(name string, v uint64) {
			n := metricName(prog(), name)
			fmt.Fprintf(w, "# TYPE %s counter\n%s %d\n", n, n, v)
		}
		gauge("parked", "%d", srv.Parked())
		gauge("active", "%d", srv.Active())
		counter("bytes_in", srv.BytesIn())
		counter("bytes_out", srv.BytesOut())
		counter("sessions", srv.Sessions())
		gs := srv.Gate().Snapshot()
		open := 0
		if gs.Open {
			open = 1
		}
		gauge("gate_open", "%d", open)
		gauge("load", "%.3f", gs.Load)
		inBps, outBps := srv.BandwidthRates()
		gauge("ingress_bps", "%d", inBps)
		gauge("egress_bps", "%d", outBps)
		throttled := 0
		if srv.BandwidthThrottled() {
			throttled = 1
		}
		gauge("bandwidth_throttled", "%d", throttled)
	})
}

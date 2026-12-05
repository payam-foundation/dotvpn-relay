package doctor

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/payam-foundation/dotvpn-relay/internal/domaincheck"
	"github.com/payam-foundation/dotvpn-relay/internal/host"
)

func healthy() Inputs {
	return Inputs{
		Facts: host.Facts{Linux: true, ClockSynced: true, Somaxconn: 4096, Nofile: 1 << 20,
			TimeWait: 10, DiskFreeKB: 1 << 22},
		Listen: ":443", DNSListen: ":53", Decoy: "127.0.0.1:8443", AdminListen: "127.0.0.1:9101",
		UnitState: "active",
		Listening: func(string, int) bool { return true },
		Dial:      func(context.Context, string) error { return nil },
	}
}

func find(r Report, id string) Check {
	for _, c := range r.Checks {
		if c.ID == id {
			return c
		}
	}
	return Check{ID: "missing:" + id}
}

func TestRunHealthy(t *testing.T) {
	r := Run(context.Background(), healthy())
	if r.Worst() != OK || r.Err() != nil {
		t.Fatalf("worst %v err %v: %+v", r.Worst(), r.Err(), r.Checks)
	}
	if r.Mode != "l7" {
		t.Fatalf("mode %q", r.Mode)
	}
}

func TestRunFindings(t *testing.T) {
	cases := []struct {
		name string
		mut  func(*Inputs)
		id   string
		want Severity
		tune bool
	}{
		{"unit down", func(i *Inputs) { i.UnitState = "inactive" }, "systemd", Fail, false},
		{"healthz", func(i *Inputs) { i.HealthzErr = errors.New("refused") }, "healthz", Fail, false},
		{"metrics", func(i *Inputs) { i.MetricsErr = errors.New("500") }, "metrics", Fail, false},
		{"tcp closed", func(i *Inputs) { i.Listening = func(p string, _ int) bool { return p != "tcp" } }, "tcp 443", Fail, false},
		{"dns closed", func(i *Inputs) { i.Listening = func(p string, _ int) bool { return p != "udp" } }, "udp 53", Fail, false},
		{"dns off", func(i *Inputs) { i.DNSListen = "" }, "udp dns", Skip, false},
		{"decoy down", func(i *Inputs) { i.Dial = func(context.Context, string) error { return errors.New("refused") } }, "decoy", Fail, false},
		{"low somaxconn", func(i *Inputs) { i.Facts.Somaxconn = 128 }, "somaxconn", Warn, true},
		{"low nofile", func(i *Inputs) { i.Facts.Nofile = 1024 }, "nofile", Warn, true},
		{"nofile vs max_conns", func(i *Inputs) { i.MaxConns = 100000; i.Facts.Nofile = 65536 }, "nofile", Warn, true},
		{"timewait", func(i *Inputs) { i.Facts.TimeWait = 90000 }, "timewait", Warn, false},
		{"disk", func(i *Inputs) { i.Facts.DiskFreeKB = 1000 }, "disk", Fail, false},
		{"disk unknown", func(i *Inputs) { i.Facts.DiskFreeKB = -1 }, "disk", Skip, false},
		{"clock", func(i *Inputs) { i.Facts.ClockSynced = false }, "clock", Warn, false},
		{"bad listen", func(i *Inputs) { i.Listen = "nonsense" }, "listen", Fail, false},
		{"no listener info", func(i *Inputs) { i.Listening = nil }, "tcp 443", Skip, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			in := healthy()
			tc.mut(&in)
			c := find(Run(context.Background(), in), tc.id)
			if c.Severity != tc.want || c.Tunable != tc.tune {
				t.Fatalf("%+v want %v tunable=%v", c, tc.want, tc.tune)
			}
		})
	}
}

func TestL4SkipsL7Checks(t *testing.T) {
	in := healthy()
	in.Mode = "l4"
	in.Listening = func(string, int) bool { return false }
	in.Extra = []func(context.Context) []Check{func(context.Context) []Check {
		return []Check{{ID: "nft", Severity: Warn, Detail: "x"}}
	}}
	r := Run(context.Background(), in)
	for _, id := range []string{"tcp 443", "decoy", "somaxconn"} {
		if c := find(r, id); !strings.HasPrefix(c.ID, "missing") {
			t.Errorf("l4 must not run %s", id)
		}
	}
	if find(r, "nft").Severity != Warn {
		t.Fatal("extra provider not run")
	}
}

func TestDomainResults(t *testing.T) {
	in := healthy()
	in.Domain = domaincheck.Report{Results: []domaincheck.Result{
		{Name: "dns", OK: true, Detail: "a"},
		{Name: "tls", OK: false, Detail: "b"},
		{Name: "cdn", Skipped: true, Detail: "c"},
	}}
	r := Run(context.Background(), in)
	if find(r, "domain/dns").Severity != OK || find(r, "domain/tls").Severity != Fail || find(r, "domain/cdn").Severity != Skip {
		t.Fatalf("%+v", r.Checks)
	}
}

func TestReportOutputs(t *testing.T) {
	in := healthy()
	in.Facts.Somaxconn = 100
	r := Run(context.Background(), in)
	if !r.Tunable() || r.Err() != nil || r.Worst() != Warn {
		t.Fatalf("worst %v tunable %v", r.Worst(), r.Tunable())
	}
	var b bytes.Buffer
	r.Render(&b)
	if !strings.Contains(b.String(), "fix: dotvpn-relay tune apply") || !strings.Contains(b.String(), "1 warn") {
		t.Fatal(b.String())
	}
	b.Reset()
	if err := r.JSON(&b); err != nil {
		t.Fatal(err)
	}
	var back struct {
		Mode   string `json:"mode"`
		Checks []struct {
			ID       string `json:"id"`
			Severity string `json:"severity"`
		} `json:"checks"`
	}
	if err := json.Unmarshal(b.Bytes(), &back); err != nil {
		t.Fatal(err)
	}
	var seen bool
	for _, c := range back.Checks {
		if c.ID == "somaxconn" && c.Severity == "warn" {
			seen = true
		}
	}
	if !seen || back.Mode != "l7" {
		t.Fatal(b.String())
	}
	in.UnitState = "failed"
	if Run(context.Background(), in).Err() == nil {
		t.Fatal("fail must give an error")
	}
}

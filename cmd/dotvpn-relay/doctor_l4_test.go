package main

import (
	"context"
	"errors"
	"net/netip"
	"testing"

	"github.com/payam-foundation/dotvpn-relay/internal/config"
	"github.com/payam-foundation/dotvpn-relay/internal/doctor"
	"github.com/payam-foundation/dotvpn-relay/internal/host"
	"github.com/payam-foundation/dotvpn-relay/internal/sys"
)

func sev(cs []doctor.Check, id string) doctor.Severity {
	for _, c := range cs {
		if c.ID == id {
			return c.Severity
		}
	}
	return -1
}

func TestL4Checks(t *testing.T) {
	c := &config.Config{Mode: "l4", L4: config.L4{Target: "node.example.com", TCPPort: 443}}
	env := l4Env{
		Runner: &sys.Fake{Err: map[string]error{"nft list table inet dotvpn_relay": errors.New("No such file or directory")}},
		Resolve: func(context.Context, string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("192.0.2.1")}, nil
		},
		Dial: func(context.Context, string) error { return nil },
	}
	f := host.Facts{Nft: true, IPForward4: false, ConntrackMax: 1000, ConntrackCnt: 900, Firewalls: []string{"ufw"}}
	cs := l4Checks(context.Background(), c, f, env, "dotvpn_relay")
	want := map[string]doctor.Severity{"l4/nft": doctor.OK, "l4/table": doctor.Fail, "l4/forward": doctor.Fail,
		"l4/conntrack": doctor.Warn, "l4/target": doctor.OK, "l4/firewall": doctor.Warn}
	for id, w := range want {
		if got := sev(cs, id); got != w {
			t.Errorf("%s = %v, want %v", id, got, w)
		}
	}

	env.Dial = func(context.Context, string) error { return errors.New("refused") }
	env.Runner = &sys.Fake{}
	f = host.Facts{Nft: true, IPForward4: true, ConntrackMax: -1, ConntrackCnt: -1}
	cs = l4Checks(context.Background(), c, f, env, "dotvpn_relay")
	if sev(cs, "l4/target") != doctor.Fail || sev(cs, "l4/table") != doctor.OK || sev(cs, "l4/conntrack") != doctor.Skip {
		t.Fatalf("%+v", cs)
	}
}

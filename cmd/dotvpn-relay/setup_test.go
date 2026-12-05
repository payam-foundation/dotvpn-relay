package main

import (
	"bytes"
	"strings"
	"testing"

	"github.com/payam-foundation/dotvpn-relay/internal/config"
	"github.com/payam-foundation/dotvpn-relay/internal/host"
	"github.com/payam-foundation/dotvpn-relay/internal/netprobe"
	"github.com/payam-foundation/dotvpn-relay/internal/sys"
)

func capableHost() host.Facts {
	return host.Facts{Linux: true, KernelMajor: 6, KernelMinor: 1, Nft: true, IPForward4: true, IPForward6: true,
		Somaxconn: 4096, TCPSynBacklog: 4096, NetdevBacklog: 16384, RmemMax: 16 << 20, WmemMax: 16 << 20,
		Nofile: 1 << 20, ConntrackMax: 1 << 20, ConntrackCnt: 0, MemKB: 4 << 20, CPUs: 2,
		NICs: []host.NIC{{Name: "eth0", Default: true, RxQueues: 2, RPS: true}}}
}

func newCfg() *config.Config {
	c := &config.Config{Decoy: "127.0.0.1:8443"}
	c.Defaults()
	return c
}

func TestDecideSetup(t *testing.T) {
	reach := netprobe.Probe{TargetKnown: true, TargetReachable: true}
	for _, tc := range []struct {
		name     string
		o        setupOpts
		f        host.Facts
		wantMode string
		override bool
		wantErr  string
	}{
		{"auto ip only", setupOpts{Mode: "auto", Target: "node.example.com"}, capableHost(), "l7", false, ""},
		{"throughput -> l4", setupOpts{Intent: netprobe.Intent{Throughput: true}, Target: "node.example.com"}, capableHost(), "l4", false, ""},
		{"dpi+throughput -> hybrid", setupOpts{Intent: netprobe.Intent{DPI: true, Throughput: true}, Target: "node.example.com", UDPPort: 51820}, capableHost(), "hybrid", false, ""},
		{"override recorded", setupOpts{Mode: "l4", Target: "node.example.com"}, capableHost(), "l4", true, ""},
		{"l4 without nft refused", setupOpts{Mode: "l4", Target: "node.example.com"}, host.Facts{Linux: true, KernelMajor: 6}, "", false, "not available"},
		{"l4 needs target", setupOpts{Mode: "l4"}, capableHost(), "", false, "l4.target"},
		{"bad mode", setupOpts{Mode: "l5"}, capableHost(), "", false, "mode must be"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := newCfg()
			rep, err := decideSetup(c, tc.o, tc.f, reach)
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("err %v, want %q", err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if rep.Mode != tc.wantMode || c.Mode != tc.wantMode || rep.Override != tc.override {
				t.Fatalf("mode %s/%s override %v, want %s/%v", rep.Mode, c.Mode, rep.Override, tc.wantMode, tc.override)
			}
			if rep.Tune == nil {
				t.Fatal("Tune must be an empty list, not null, for --json")
			}
		})
	}
}

func TestDecideSetupHybridDropsTCP(t *testing.T) {
	c := newCfg()
	_, err := decideSetup(c, setupOpts{Mode: "hybrid", Target: "n.example.com", TCPPort: 443, UDPPort: 51820}, capableHost(), netprobe.Probe{})
	if err != nil {
		t.Fatal(err)
	}
	if c.L4.TCPPort != 0 || c.L4.UDPPort != 51820 {
		t.Fatalf("hybrid l4 ports %+v: userspace must own TCP", c.L4)
	}
}

func TestDecideSetupL4Defaults(t *testing.T) {
	c := newCfg()
	c.DNSListen = ":53"
	c.Domain = "relay.example.com"
	if _, err := decideSetup(c, setupOpts{Mode: "l4", Target: "n.example.com"}, capableHost(), netprobe.Probe{}); err != nil {
		t.Fatal(err)
	}
	if c.L4.TCPPort != 443 || c.DNSListen != "" || len(c.L4.Devices) != 1 {
		t.Fatalf("l4 defaults not applied: %+v dns=%q", c.L4, c.DNSListen)
	}
}

func TestParseIntent(t *testing.T) {
	in, err := parseIntent("dpi, throughput")
	if err != nil || !in.DPI || !in.Throughput || in.HideNode {
		t.Fatalf("%+v %v", in, err)
	}
	if _, err := parseIntent("bogus"); err == nil {
		t.Fatal("unknown intent accepted")
	}
}

func TestRecordSetup(t *testing.T) {
	f := &sys.Fake{}
	if err := recordSetup(f, "/etc/x", setupReport{Mode: "l4", Override: true}); err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(f.Files["/etc/x/setup.json"], []byte(`"override": true`)) {
		t.Fatalf("override not recorded: %s", f.Files["/etc/x/setup.json"])
	}
}

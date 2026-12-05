package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestMigrateBeatModeFromControlURL(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "c.yaml")
	raw := "listen: \":443\"\ndecoy: 127.0.0.1:8443\nidentity_key: x\ncontrol_url: https://ctrl.dotvpn.org/api\n"
	if err := os.WriteFile(path, []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}
	// identity_key "x" fails Decode later; Load still validates decoy etc.
	// Use a minimal valid decoy-only file — identity not validated in config.
	c, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if c.BeatMode != BeatNormal {
		t.Fatalf("beat_mode = %q, want normal (migrated from control_url)", c.BeatMode)
	}
}

func TestDefaultBeatDisabled(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "c.yaml")
	if err := os.WriteFile(path, []byte("listen: \":443\"\ndecoy: 127.0.0.1:8443\nidentity_key: x\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if c.BeatMode != BeatDisabled {
		t.Fatalf("beat_mode = %q, want disabled", c.BeatMode)
	}
}

func TestBeatInterval(t *testing.T) {
	base, jitter, ok := BeatInterval(BeatNormal)
	if !ok || base != 45*time.Second || jitter != 30*time.Second {
		t.Fatalf("normal: %v %v %v", base, jitter, ok)
	}
	if base+jitter >= 90*time.Second {
		t.Fatal("normal interval must stay under 90s stale window")
	}
	base, jitter, ok = BeatInterval(BeatConservative)
	if !ok || base != time.Hour {
		t.Fatalf("conservative: %v %v %v", base, jitter, ok)
	}
	base, _, ok = BeatInterval(BeatTelemetry)
	if !ok || base != 12*time.Hour {
		t.Fatalf("telemetry: %v %v", base, ok)
	}
	if _, _, ok := BeatInterval(BeatDisabled); ok {
		t.Fatal("disabled should not beat")
	}
}

func TestDomainAndDNSListen(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "c.yaml")
	raw := "listen: \":443\"\ndecoy: 127.0.0.1:8443\nidentity_key: x\ndomain: relay.example.com\ndns_listen: \":53\"\n"
	if err := os.WriteFile(path, []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if c.Domain != "relay.example.com" || c.CheckDomain() != "relay.example.com" {
		t.Fatalf("domain=%q CheckDomain=%q", c.Domain, c.CheckDomain())
	}
	if c.DNSListen != ":53" {
		t.Fatalf("dns_listen=%q", c.DNSListen)
	}

	bad := filepath.Join(dir, "bad.yaml")
	if err := os.WriteFile(bad, []byte("listen: \":443\"\ndecoy: 127.0.0.1:8443\nidentity_key: x\ndns_listen: \":53\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(bad); err == nil {
		t.Fatal("expected error when dns_listen set without domain")
	}
}

func TestBandwidthAvgValidation(t *testing.T) {
	c := &Config{
		Listen: ":443", Decoy: "127.0.0.1:1", AdminListen: "127.0.0.1:9101",
		BeatMode: BeatDisabled, BandwidthAvgWindow: "24h", BandwidthAvgCapMbps: 100,
	}
	if err := c.Validate(); err == nil {
		t.Fatal("expected error when throttle missing")
	}
	c.BandwidthThrottleMbps = 100
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
}

func TestLoadIgnoresRemovedKeys(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "c.yaml")
	raw := "listen: \":443\"\ndecoy: 127.0.0.1:8443\nidentity_key: x\ndns_zone: z.example.com\nsni: a.example.com\n"
	if err := os.WriteFile(path, []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path); err != nil {
		t.Fatalf("removed keys must not fail Load: %v", err)
	}
	bad := filepath.Join(dir, "bad.yaml")
	if err := os.WriteFile(bad, []byte("listen: \":443\"\ndecoy: 127.0.0.1:8443\nidentity_key: x\nbogus: 1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(bad); err == nil {
		t.Fatal("unknown keys must still fail Load")
	}
}

func TestParseIdle(t *testing.T) {
	for in, want := range map[string]time.Duration{"": 0, "0": -1, "2m": 2 * time.Minute, " 90s ": 90 * time.Second} {
		got, err := ParseIdle(in)
		if err != nil || got != want {
			t.Errorf("ParseIdle(%q) = %v, %v; want %v", in, got, err, want)
		}
	}
	for _, bad := range []string{"x", "-1s", "5"} {
		if _, err := ParseIdle(bad); err == nil {
			t.Errorf("ParseIdle(%q) accepted", bad)
		}
	}
}

func TestModeValidation(t *testing.T) {
	l7 := Config{Decoy: "127.0.0.1:8443"}
	l4 := L4{Target: "node.example.org", TCPPort: 443}
	cases := []struct {
		name string
		c    Config
		bad  bool
	}{
		{"default is l7", l7, false},
		{"explicit l7", Config{Mode: "l7", Decoy: "d:1"}, false},
		{"unknown mode", Config{Mode: "l5", Decoy: "d:1"}, true},
		{"l7 needs decoy", Config{Mode: "l7"}, true},
		{"l4 needs no decoy", Config{Mode: "l4", L4: l4}, false},
		{"l4 needs target", Config{Mode: "l4", L4: L4{TCPPort: 443}}, true},
		{"l4 needs a port", Config{Mode: "l4", L4: L4{Target: "n.example"}}, true},
		{"l4 target with port", Config{Mode: "l4", L4: L4{Target: "n.example:443", TCPPort: 443}}, true},
		{"l4 ip target", Config{Mode: "l4", L4: L4{Target: "203.0.113.7", UDPPort: 4443}}, false},
		{"l4 bad port", Config{Mode: "l4", L4: L4{Target: "n.example", TCPPort: 70000}}, true},
		{"l4 bad device", Config{Mode: "l4", L4: L4{Target: "n.example", TCPPort: 443, Devices: []string{"eth0;x"}}}, true},
		{"l4 bad interval", Config{Mode: "l4", L4: L4{Target: "n.example", TCPPort: 443, ResolveInterval: "soon"}}, true},
		{"l4 rejects dns carrier", Config{Mode: "l4", DNSListen: ":53", Domain: "d.example", L4: l4}, true},
		{"hybrid ok", Config{Mode: "hybrid", Decoy: "d:1", L4: L4{Target: "n.example", UDPPort: 4443}}, false},
		{"hybrid tcp overlap", Config{Mode: "hybrid", Decoy: "d:1", L4: L4{Target: "n.example", TCPPort: 443, UDPPort: 4443}}, true},
		{"hybrid needs udp", Config{Mode: "hybrid", Decoy: "d:1", L4: L4{Target: "n.example"}}, true},
		{"hybrid udp overlaps dns", Config{Mode: "hybrid", Decoy: "d:1", DNSListen: ":53", Domain: "d.example", L4: L4{Target: "n.example", UDPPort: 53}}, true},
		{"hybrid needs decoy", Config{Mode: "hybrid", L4: L4{Target: "n.example", UDPPort: 4443}}, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := tc.c
			c.Defaults()
			if err := c.Validate(); (err != nil) != tc.bad {
				t.Fatalf("err = %v, bad = %v", err, tc.bad)
			}
		})
	}
}

func TestModeRoundTripAndOldConfig(t *testing.T) {
	path := filepath.Join(t.TempDir(), "c.yaml")
	c := &Config{Mode: "hybrid", Decoy: "d:1", IdentityKey: "x", L4: L4{Target: "n.example", UDPPort: 4443, Devices: []string{"eth0"}}}
	c.Defaults()
	if err := Save(path, c); err != nil {
		t.Fatal(err)
	}
	got, err := Load(path)
	if err != nil || got.Mode != "hybrid" || got.L4.UDPPort != 4443 || !got.HasL4() || !got.HasL7() {
		t.Fatalf("%+v %v", got, err)
	}
	// An l7 config must not grow l4 keys, so a rollback to an older binary still loads it.
	l7 := &Config{Decoy: "d:1", IdentityKey: "x"}
	l7.Defaults()
	if err := Save(path, l7); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(path)
	if strings.Contains(string(b), "l4:") {
		t.Fatalf("l7 config carries l4 block:\n%s", b)
	}
	old, err := Load(path)
	if err != nil || old.Mode != "l7" || old.HasL4() {
		t.Fatalf("%+v %v", old, err)
	}
}

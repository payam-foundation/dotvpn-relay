package l4

import (
	"context"
	"errors"
	"flag"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/payam-foundation/dotvpn-relay/internal/sys"
)

var update = flag.Bool("update", false, "rewrite golden files")

func ips(s ...string) []netip.Addr {
	var out []netip.Addr
	for _, v := range s {
		out = append(out, netip.MustParseAddr(v))
	}
	return out
}

func TestRenderGolden(t *testing.T) {
	cases := map[string]Spec{
		"tcp_v4":          {Table: "relay", TCPPort: 443, Targets: ips("203.0.113.7")},
		"tcp_udp_dual":    {Table: "relay", TCPPort: 443, UDPPort: 4443, Targets: ips("203.0.113.7", "2001:db8::7")},
		"udp_only_v6":     {Table: "relay", UDPPort: 51820, Targets: ips("2001:db8::7")},
		"flowtable":       {Table: "relay", TCPPort: 443, UDPPort: 4443, Targets: ips("203.0.113.7"), Devices: []string{"eth0", "eth1"}},
		"rate_no_offload": {Table: "relay", TCPPort: 443, Targets: ips("203.0.113.7"), Devices: []string{"eth0"}, RateMbps: 100},
	}
	for name, s := range cases {
		t.Run(name, func(t *testing.T) {
			if err := s.Validate(); err != nil {
				t.Fatal(err)
			}
			got := Render(s)
			path := filepath.Join("testdata", name+".golden")
			if *update {
				if err := os.WriteFile(path, []byte(got), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			want, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if got != string(want) {
				t.Fatalf("ruleset changed; run go test -update\n--- got\n%s", got)
			}
		})
	}
}

func TestRenderIsDeterministicAndPicksLowest(t *testing.T) {
	a := Render(Spec{Table: "t", TCPPort: 443, Targets: ips("203.0.113.9", "203.0.113.7", "::ffff:203.0.113.8")})
	b := Render(Spec{Table: "t", TCPPort: 443, Targets: ips("203.0.113.8", "203.0.113.7", "203.0.113.9")})
	if a != b || !strings.Contains(a, "203.0.113.7:443") || strings.Contains(a, "203.0.113.9") {
		t.Fatalf("not deterministic or not lowest:\n%s", a)
	}
}

func TestRenderTouchesOnlyOwnTable(t *testing.T) {
	r := Render(Spec{Table: "mine", TCPPort: 443, Targets: ips("203.0.113.7"), Devices: []string{"eth0"}})
	for _, bad := range []string{"flush ruleset", "delete table inet other", "table ip ", "table ip6 "} {
		if strings.Contains(r, bad) {
			t.Errorf("ruleset contains %q", bad)
		}
	}
	if strings.Count(r, "delete table") != 1 || !strings.HasPrefix(r, "table inet mine\ndelete table inet mine\n") {
		t.Fatalf("table replace must be a single own-table delete:\n%s", r)
	}
}

func TestValidate(t *testing.T) {
	ok := Spec{Table: "relay", TCPPort: 443, Targets: ips("203.0.113.7")}
	cases := []struct {
		name string
		mut  func(*Spec)
		bad  bool
	}{
		{"ok", func(*Spec) {}, false},
		{"table caps", func(s *Spec) { s.Table = "Relay" }, true},
		{"table dash", func(s *Spec) { s.Table = "dotvpn-relay" }, true},
		{"table inject", func(s *Spec) { s.Table = "x\nflush ruleset" }, true},
		{"table empty", func(s *Spec) { s.Table = "" }, true},
		{"no ports", func(s *Spec) { s.TCPPort = 0 }, true},
		{"port range", func(s *Spec) { s.TCPPort = 70000 }, true},
		{"neg port", func(s *Spec) { s.UDPPort = -1 }, true},
		{"device inject", func(s *Spec) { s.Devices = []string{"eth0; drop"} }, true},
		{"device ok", func(s *Spec) { s.Devices = []string{"ens3", "br-lan.10"} }, false},
		{"rate neg", func(s *Spec) { s.RateMbps = -1 }, true},
		{"loopback", func(s *Spec) { s.Targets = ips("127.0.0.1") }, true},
		{"unspecified", func(s *Spec) { s.Targets = ips("0.0.0.0") }, true},
		{"multicast", func(s *Spec) { s.Targets = ips("224.0.0.1") }, true},
		{"zone", func(s *Spec) { s.Targets = []netip.Addr{netip.MustParseAddr("fe80::1%eth0")} }, true},
		{"invalid addr", func(s *Spec) { s.Targets = []netip.Addr{{}} }, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := ok
			tc.mut(&s)
			if err := s.Validate(); (err != nil) != tc.bad {
				t.Fatalf("err %v bad=%v", err, tc.bad)
			}
		})
	}
}

func TestTableName(t *testing.T) {
	for in, want := range map[string]string{
		"dotvpn-relay": "dotvpn_relay", "Relay": "relay", "9lives": "_9lives", "": "_",
		strings.Repeat("a", 40): strings.Repeat("a", 31),
	} {
		got := TableName(in)
		if got != want || !tableRE.MatchString(got) {
			t.Errorf("%q -> %q want %q", in, got, want)
		}
	}
}

func TestApply(t *testing.T) {
	ctx := context.Background()
	s := Spec{Table: "relay", TCPPort: 443, Targets: ips("203.0.113.7")}
	fk := &sys.Fake{}
	if err := Apply(ctx, fk, s); err != nil {
		t.Fatal(err)
	}
	if got := fk.Ran(); len(got) != 2 || got[0] != "nft -c -f -" || got[1] != "nft -f -" {
		t.Fatalf("must dry-check then apply: %v", got)
	}
	if fk.Calls()[1].Stdin != Render(s) {
		t.Fatal("applied ruleset differs from Render")
	}

	rej := &sys.Fake{Err: map[string]error{"nft -c -f -": errors.New("syntax")}}
	if err := Apply(ctx, rej, s); err == nil || len(rej.Cmds) != 1 {
		t.Fatalf("a rejected check must stop before apply: %v %v", err, rej.Ran())
	}
	if err := Apply(ctx, &sys.Fake{}, Spec{Table: "relay", TCPPort: 443}); err == nil {
		t.Fatal("no target must fail")
	}
	if err := Apply(ctx, &sys.Fake{}, Spec{}); err == nil {
		t.Fatal("invalid spec must fail")
	}
	bad := &sys.Fake{Err: map[string]error{"nft -f -": errors.New("boom")}}
	if err := Apply(ctx, bad, s); err == nil {
		t.Fatal("apply error must surface")
	}
}

func TestRemove(t *testing.T) {
	fk := &sys.Fake{}
	if err := Remove(context.Background(), fk, "relay"); err != nil {
		t.Fatal(err)
	}
	if fk.Calls()[0].Stdin != "table inet relay\ndelete table inet relay\n" {
		t.Fatalf("%q", fk.Calls()[0].Stdin)
	}
	if Remove(context.Background(), fk, "bad name") == nil {
		t.Fatal("invalid name must fail")
	}
	if Remove(context.Background(), &sys.Fake{Err: map[string]error{"nft -f -": errors.New("x")}}, "relay") == nil {
		t.Fatal("error must surface")
	}
}

const countersJSON = `{"nftables":[{"metainfo":{"version":"1.0.9"}},
{"counter":{"family":"inet","name":"to_node","table":"relay","handle":2,"packets":10,"bytes":1500}},
{"counter":{"family":"inet","name":"from_node","table":"relay","handle":3,"packets":8,"bytes":9000}}]}`

func TestReadStats(t *testing.T) {
	ctx := context.Background()
	key := "nft -j list counters table inet relay"
	fk := &sys.Fake{Out: map[string]string{key: countersJSON}, Files: map[string][]byte{
		"/proc/sys/net/netfilter/nf_conntrack_count": []byte("42\n")}}
	st, err := ReadStats(ctx, fk, "relay")
	if err != nil || !st.Present || st.ToNode != (Counter{10, 1500}) || st.FromNode != (Counter{8, 9000}) || st.Conntrack != 42 {
		t.Fatalf("%+v %v", st, err)
	}

	absent := &sys.Fake{Err: map[string]error{key: errors.New("nft: Error: No such file or directory")}}
	if st, err := ReadStats(ctx, absent, "relay"); err != nil || st.Present || st.Conntrack != -1 {
		t.Fatalf("absent table: %+v %v", st, err)
	}
	if _, err := ReadStats(ctx, &sys.Fake{Err: map[string]error{key: errors.New("denied")}}, "relay"); err == nil {
		t.Fatal("other errors must surface")
	}
	if _, err := ReadStats(ctx, &sys.Fake{Out: map[string]string{key: "not json"}}, "relay"); err == nil {
		t.Fatal("bad json must fail")
	}
}

func TestInstalled(t *testing.T) {
	ctx := context.Background()
	key := "nft list table inet relay"
	if ok, err := Installed(ctx, &sys.Fake{}, "relay"); !ok || err != nil {
		t.Fatal(ok, err)
	}
	if ok, err := Installed(ctx, &sys.Fake{Err: map[string]error{key: errors.New("No such file or directory")}}, "relay"); ok || err != nil {
		t.Fatal(ok, err)
	}
	if _, err := Installed(ctx, &sys.Fake{Err: map[string]error{key: errors.New("denied")}}, "relay"); err == nil {
		t.Fatal("error must surface")
	}
}

func TestClampInterval(t *testing.T) {
	for in, want := range map[time.Duration]time.Duration{0: time.Minute, time.Second: MinInterval, 5 * time.Minute: 5 * time.Minute, 48 * time.Hour: MaxInterval} {
		if got := ClampInterval(in); got != want {
			t.Errorf("%v -> %v want %v", in, got, want)
		}
	}
}

// fakeDNS answers from a mutable set and can fail on demand.
type fakeDNS struct {
	mu    sync.Mutex
	addrs []netip.Addr
	err   error
	calls int
}

func (d *fakeDNS) set(a []netip.Addr, err error) { d.mu.Lock(); d.addrs, d.err = a, err; d.mu.Unlock() }
func (d *fakeDNS) resolve(context.Context, string) ([]netip.Addr, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.calls++
	return d.addrs, d.err
}

// applied counts real (non -c) rulesets installed and table removals.
func applied(f *sys.Fake) (rules []string, removes int) {
	for _, c := range f.Calls() {
		if strings.Join(c.Args, " ") != "-f -" {
			continue
		}
		if strings.Contains(c.Stdin, "chain prerouting") {
			rules = append(rules, c.Stdin)
		} else {
			removes++
		}
	}
	return
}

func TestReconciler(t *testing.T) {
	dns := &fakeDNS{addrs: ips("203.0.113.7")}
	fk := &sys.Fake{}
	appliedCh := make(chan Spec, 8)
	r := &Reconciler{
		Runner: fk, Resolve: dns.resolve, Host: "node.example",
		Base:    Spec{Table: "relay", TCPPort: 443},
		Applied: func(s Spec) { appliedCh <- s },
	}
	r.fast = time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { r.Run(ctx); close(done) }()

	wait := func(want string) {
		t.Helper()
		select {
		case s := <-appliedCh:
			if !strings.Contains(Render(s), want) {
				t.Fatalf("applied %s, want %s", Render(s), want)
			}
		case <-time.After(3 * time.Second):
			t.Fatalf("no apply for %s", want)
		}
	}
	wait("203.0.113.7:443")

	// Same answer: no re-apply.
	time.Sleep(20 * time.Millisecond)
	if rules, _ := applied(fk); len(rules) != 1 {
		t.Fatalf("unchanged DNS must not re-apply, got %d", len(rules))
	}
	// Failure keeps the last ruleset.
	dns.set(nil, errors.New("servfail"))
	time.Sleep(20 * time.Millisecond)
	if rules, removes := applied(fk); len(rules) != 1 || removes != 0 {
		t.Fatalf("lookup failure must keep rules: %d applied %d removed", len(rules), removes)
	}
	// IP change re-applies.
	dns.set(ips("203.0.113.8"), nil)
	wait("203.0.113.8:443")

	cancel()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("reconciler did not stop")
	}
	if _, removes := applied(fk); removes != 1 {
		t.Fatalf("stop must remove the table once, got %d", removes)
	}
}

func TestReconcilerRetriesAfterFailedApply(t *testing.T) {
	dns := &fakeDNS{addrs: ips("203.0.113.7")}
	fk := &sys.Fake{Err: map[string]error{"nft -c -f -": errors.New("kernel lacks nat")}}
	r := &Reconciler{Runner: fk, Resolve: dns.resolve, Host: "n", Base: Spec{Table: "relay", TCPPort: 443}}
	r.fast = time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { r.Run(ctx); close(done) }()
	deadline := time.Now().Add(3 * time.Second)
	for {
		n := len(fk.Calls())
		if n >= 3 || time.Now().After(deadline) {
			if n < 3 {
				t.Fatal("failed apply must be retried")
			}
			break
		}
		time.Sleep(time.Millisecond)
	}
	cancel()
	<-done
}

func TestMonitorSamples(t *testing.T) {
	f := &sys.Fake{Out: map[string]string{
		"nft -j list counters table inet t": `{"nftables":[{"counter":{"name":"to_node","packets":3,"bytes":3000}},{"counter":{"name":"from_node","packets":2,"bytes":9000}}]}`,
	}, Files: map[string][]byte{"/proc/sys/net/netfilter/nf_conntrack_count": []byte("7\n")}}
	m := &Monitor{Runner: f, Table: "t", Interval: 5 * time.Millisecond}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { m.Run(ctx); close(done) }()
	deadline := time.Now().Add(2 * time.Second)
	for m.Totals().BytesIn == 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	cancel()
	<-done
	got := m.Totals()
	if got.BytesIn != 3000 || got.BytesOut != 9000 || got.Conntrack != 7 {
		t.Fatalf("%+v", got)
	}
}

// flowRejecter fails the dry check for any ruleset that has a flowtable, like a
// kernel without nf_flow_table.
type flowRejecter struct {
	sys.Fake
	applied []string
}

func (f *flowRejecter) Run(_ context.Context, c sys.Cmd) ([]byte, error) {
	if len(c.Args) > 0 && c.Args[0] == "-c" && strings.Contains(c.Stdin, "flowtable") {
		return nil, errors.New("no flowtable")
	}
	if c.Args[0] == "-f" {
		f.applied = append(f.applied, c.Stdin)
	}
	return nil, nil
}

func TestApplyFallsBackWithoutFlowtable(t *testing.T) {
	s := Spec{Table: "relay", TCPPort: 443, Targets: ips("203.0.113.7"), Devices: []string{"eth0"}}
	f := &flowRejecter{}
	if err := Apply(context.Background(), f, s); err != nil {
		t.Fatal(err)
	}
	if len(f.applied) != 1 || strings.Contains(f.applied[0], "flowtable") {
		t.Fatalf("expected the ruleset without offload: %v", f.applied)
	}
}

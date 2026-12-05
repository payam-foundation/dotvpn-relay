package tune

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/payam-foundation/dotvpn-relay/internal/host"
	"github.com/payam-foundation/dotvpn-relay/internal/sys"
)

func weak() host.Facts {
	return host.Facts{
		Linux: true, Somaxconn: 128, TCPSynBacklog: 128, NetdevBacklog: 1000, RmemMax: 212992, WmemMax: 212992,
		Nofile: 1024, MemKB: 4 << 20, CPUs: 4, ConntrackMax: 65536, ConntrackCnt: -1,
		NICs: []host.NIC{{Name: "eth0", RxQueues: 1, Default: true}},
	}
}

func keys(cs []Change) []string {
	var k []string
	for _, c := range cs {
		k = append(k, c.Key)
	}
	return k
}

func TestPlan(t *testing.T) {
	strong := host.Facts{Linux: true, Somaxconn: 65535, TCPSynBacklog: 65535, NetdevBacklog: 65535,
		RmemMax: 1 << 30, WmemMax: 1 << 30, Nofile: 1 << 20, IPForward4: true, IPForward6: true,
		ConntrackMax: 1 << 21, MemKB: 4 << 20, CPUs: 4, ConntrackCnt: -1,
		NICs: []host.NIC{{Name: "eth0", RxQueues: 4, RPS: true, Default: true}}}
	l7Keys := []string{"net.core.somaxconn", "net.ipv4.tcp_max_syn_backlog", "net.core.netdev_max_backlog",
		"net.core.rmem_max", "net.core.wmem_max", "LimitNOFILE"}
	cases := []struct {
		name  string
		f     host.Facts
		mode  string
		conns int
		want  []string
	}{
		{"l7 weak", weak(), "l7", 0, l7Keys},
		{"strong host needs nothing", strong, "hybrid", 0, nil},
		{"not linux", host.Facts{}, "l7", 0, nil},
		{"container without NET_ADMIN", func() host.Facts { f := weak(); f.Container = true; return f }(), "l7", 0, nil},
		{"container with NET_ADMIN", func() host.Facts { f := weak(); f.Container, f.NetAdmin = true, true; return f }(), "l7", 0, l7Keys},
		{"l4 adds forwarding conntrack rps", weak(), "l4", 0,
			append(append([]string{}, l7Keys...), "net.ipv4.ip_forward", "net.ipv6.conf.all.forwarding", "net.netfilter.nf_conntrack_max", "eth0")},
		{"l7 never touches forwarding", weak(), "l7", 0, l7Keys},
		{"nofile ok for small max_conns", func() host.Facts { f := weak(); f.Nofile = 2048; return f }(), "l7", 1000,
			[]string{"net.core.somaxconn", "net.ipv4.tcp_max_syn_backlog", "net.core.netdev_max_backlog", "net.core.rmem_max", "net.core.wmem_max"}},
		{"unknown values are left alone", func() host.Facts {
			f := weak()
			f.Somaxconn, f.TCPSynBacklog, f.NetdevBacklog, f.RmemMax, f.WmemMax, f.Nofile = -1, -1, -1, -1, -1, -1
			return f
		}(), "l7", 0, nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := keys(Plan(tc.f, tc.mode, tc.conns))
			if !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("got %v want %v", got, tc.want)
			}
		})
	}
}

func TestConntrackTargetBounds(t *testing.T) {
	for kb, want := range map[int64]int64{512 << 10: 262144, 4 << 20: 262144, 8 << 20: 524288, 64 << 20: 1 << 21} {
		if got := conntrackTarget(kb); got != want {
			t.Errorf("%d kB: %d want %d", kb, got, want)
		}
	}
}

func TestRPSMask(t *testing.T) {
	for n, want := range map[int]string{2: "3", 4: "f", 8: "ff", 64: "ffffffffffffffff", 200: "ffffffffffffffff"} {
		if got := rpsMask(n); got != want {
			t.Errorf("%d: %s want %s", n, got, want)
		}
	}
}

func TestApplyRevertRoundTrip(t *testing.T) {
	ctx := context.Background()
	p := PathsFor("relay")
	fk := &sys.Fake{}
	plan := Plan(weak(), "l4", 0)
	if err := Apply(ctx, fk, p, plan); err != nil {
		t.Fatal(err)
	}
	conf := string(fk.Files[p.Sysctl])
	for _, w := range []string{"net.core.somaxconn = 4096", "net.ipv4.ip_forward = 1"} {
		if !strings.Contains(conf, w) {
			t.Errorf("sysctl file missing %q:\n%s", w, conf)
		}
	}
	if !strings.Contains(string(fk.Files[p.DropIn]), "LimitNOFILE=1048576") {
		t.Errorf("drop-in: %s", fk.Files[p.DropIn])
	}
	if !strings.Contains(string(fk.Files[p.Tmpfiles]), "w /sys/class/net/eth0/queues/rx-0/rps_cpus - - - - f") {
		t.Errorf("tmpfiles: %s", fk.Files[p.Tmpfiles])
	}
	st, err := Load(fk, p)
	if err != nil || st.Sysctl["net.core.somaxconn"].Prev != "128" || st.Nofile != "1048576" || st.RPS["eth0"].Queues != 1 {
		t.Fatalf("state %+v err %v", st, err)
	}

	fk.Cmds = nil
	if err := Revert(ctx, fk, p); err != nil {
		t.Fatal(err)
	}
	ran := strings.Join(fk.Ran(), "\n")
	for _, w := range []string{"sysctl -q -w net.core.somaxconn=128", "sysctl -q -w net.ipv4.ip_forward=0", "systemctl daemon-reload"} {
		if !strings.Contains(ran, w) {
			t.Errorf("revert missing %q in:\n%s", w, ran)
		}
	}
	if len(fk.Files) != 0 {
		t.Fatalf("files left behind: %v", fk.Files)
	}
	if st, _ := Load(fk, p); !st.Empty() {
		t.Fatal("state not cleared")
	}
}

func TestApplyKeepsOriginalPrev(t *testing.T) {
	ctx := context.Background()
	p := PathsFor("relay")
	fk := &sys.Fake{}
	if err := Apply(ctx, fk, p, []Change{{Kind: KindSysctl, Key: "net.core.somaxconn", Have: "128", Want: "1024"}}); err != nil {
		t.Fatal(err)
	}
	if err := Apply(ctx, fk, p, []Change{{Kind: KindSysctl, Key: "net.core.somaxconn", Have: "1024", Want: "4096"}}); err != nil {
		t.Fatal(err)
	}
	st, _ := Load(fk, p)
	if e := st.Sysctl["net.core.somaxconn"]; e.Prev != "128" || e.Want != "4096" {
		t.Fatalf("%+v", e)
	}
}

func TestApplyEdgeCases(t *testing.T) {
	ctx := context.Background()
	p := PathsFor("relay")
	fk := &sys.Fake{}
	if err := Apply(ctx, fk, p, nil); err != nil || len(fk.Files) != 0 {
		t.Fatal("empty plan must be a no-op")
	}
	if err := Apply(ctx, fk, p, []Change{{Kind: "bogus"}}); err == nil {
		t.Fatal("unknown kind must error")
	}
	bad := &sys.Fake{Files: map[string][]byte{p.State: []byte("{")}}
	if err := Apply(ctx, bad, p, plan1()); err == nil {
		t.Fatal("corrupt state must error")
	}
	boom := &sys.Fake{Err: map[string]error{"sysctl -q --load " + p.Sysctl: errors.New("denied")}}
	if err := Apply(ctx, boom, p, plan1()); err == nil {
		t.Fatal("sysctl failure must surface")
	}
	if _, ok := boom.Files[p.State]; !ok {
		t.Fatal("state must be recorded before side effects")
	}
}

func plan1() []Change {
	return []Change{{Kind: KindSysctl, Key: "net.core.somaxconn", Have: "128", Want: "4096"}}
}

func TestRevertCollectsErrors(t *testing.T) {
	p := PathsFor("relay")
	fk := &sys.Fake{Err: map[string]error{"sysctl -q -w net.core.somaxconn=128": errors.New("ro")}}
	if err := Apply(context.Background(), fk, p, plan1()); err != nil {
		t.Fatal(err)
	}
	if err := Revert(context.Background(), fk, p); err == nil {
		t.Fatal("expected joined error")
	}
	if len(fk.Files) != 0 {
		t.Fatal("revert must still remove files")
	}
	if err := Revert(context.Background(), &sys.Fake{}, p); err != nil {
		t.Fatalf("revert with nothing recorded: %v", err)
	}
}

func TestPathsCarryNoProjectName(t *testing.T) {
	p := PathsFor("svc")
	for _, f := range []string{p.Sysctl, p.DropIn, p.Tmpfiles, p.State} {
		if strings.Contains(f, "dotvpn") {
			t.Errorf("%s", f)
		}
	}
}

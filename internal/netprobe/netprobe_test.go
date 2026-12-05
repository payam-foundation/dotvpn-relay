package netprobe

import (
	"context"
	"net"
	"strings"
	"testing"

	"github.com/payam-foundation/dotvpn-relay/internal/host"
)

func ok() host.Facts {
	return host.Facts{Linux: true, Nft: true, KernelMajor: 6, KernelMinor: 1, NetAdmin: true}
}

func TestRecommend(t *testing.T) {
	cases := []struct {
		name  string
		f     func() host.Facts
		p     Probe
		in    Intent
		want  string
		block bool
	}{
		{"default is l7", ok, Probe{}, Intent{}, "l7", false},
		{"dpi", ok, Probe{}, Intent{DPI: true}, "l7", false},
		{"throughput only", ok, Probe{}, Intent{Throughput: true}, "l4", false},
		{"dpi and throughput", ok, Probe{}, Intent{DPI: true, Throughput: true}, "hybrid", false},
		{"hide node beats throughput", ok, Probe{}, Intent{HideNode: true, Throughput: true}, "l7", false},
		{"no nft forces l7", func() host.Facts { f := ok(); f.Nft = false; return f }, Probe{}, Intent{Throughput: true}, "l7", true},
		{"container no netadmin", func() host.Facts { f := ok(); f.Container, f.NetAdmin = true, false; return f }, Probe{}, Intent{Throughput: true}, "l7", true},
		{"not linux", func() host.Facts { return host.Facts{} }, Probe{}, Intent{Throughput: true}, "l7", true},
		{"old kernel", func() host.Facts { f := ok(); f.KernelMajor, f.KernelMinor = 4, 9; return f }, Probe{}, Intent{Throughput: true}, "l7", true},
		{"target unreachable", ok, Probe{TargetKnown: true}, Intent{Throughput: true}, "l7", true},
		{"hybrid degrades", func() host.Facts { f := ok(); f.Nft = false; return f }, Probe{}, Intent{DPI: true, Throughput: true}, "l7", true},
		{"target reachable", ok, Probe{TargetKnown: true, TargetReachable: true}, Intent{Throughput: true}, "l4", false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			v := Recommend(c.f(), c.p, c.in)
			if v.Mode != c.want {
				t.Fatalf("mode %q want %q: %+v", v.Mode, c.want, v)
			}
			if (len(v.Blockers) > 0) != c.block {
				t.Fatalf("blockers %v", v.Blockers)
			}
			if len(v.Reasons) == 0 {
				t.Fatal("no reasons")
			}
		})
	}
}

func TestRecommendWarnsPortBusy(t *testing.T) {
	v := Recommend(ok(), Probe{Free: map[string]bool{"tcp:443": false}}, Intent{})
	if !strings.Contains(strings.Join(v.Reasons, "|"), "443") {
		t.Fatalf("%v", v.Reasons)
	}
}

func TestObserve(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Skip(err)
	}
	defer ln.Close()
	p := Observe(context.Background(), host.Source{}, ln.Addr().String(), nil)
	if !p.TargetKnown || !p.TargetReachable {
		t.Fatalf("%+v", p)
	}
	ln.Close()
	p = Observe(context.Background(), host.Source{}, ln.Addr().String(), nil)
	if p.TargetReachable {
		t.Fatal("closed port reachable")
	}
}

func TestSplitKey(t *testing.T) {
	if p, n := splitKey("udp:51820"); p != "udp" || n != 51820 {
		t.Fatal(p, n)
	}
}

func TestExplain(t *testing.T) {
	s := Verdict{Mode: "l7", Reasons: []string{"a"}, Blockers: []string{"b"}}.Explain()
	if !strings.Contains(s, "+ a") || !strings.Contains(s, "! b") {
		t.Fatal(s)
	}
}

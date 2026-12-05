package main

import (
	"context"
	"testing"

	"github.com/payam-foundation/dotvpn-relay/internal/host"
	"github.com/payam-foundation/dotvpn-relay/internal/sys"
	"github.com/payam-foundation/dotvpn-relay/internal/tune"
)

// A plan applied and then reverted through the Runner leaves no tune file and
// restores the recorded sysctl: the round trip the tune command relies on.
func TestTuneRoundTrip(t *testing.T) {
	f := host.Facts{Linux: true, Somaxconn: 128, TCPSynBacklog: 4096, NetdevBacklog: 16384,
		RmemMax: 16 << 20, WmemMax: 16 << 20, Nofile: 1024, IPForward4: true, IPForward6: true}
	cs := tune.Plan(f, "l7", 0)
	if len(cs) == 0 {
		t.Fatal("expected changes on a default host")
	}
	r := &sys.Fake{}
	p := tune.PathsFor("dotvpn-relay")
	if err := tune.Apply(context.Background(), r, p, cs); err != nil {
		t.Fatal(err)
	}
	if st, _ := tune.Load(r, p); st.Empty() {
		t.Fatal("state not recorded")
	}
	if err := tune.Revert(context.Background(), r, p); err != nil {
		t.Fatal(err)
	}
	if len(r.Files) != 0 {
		t.Fatalf("files left after revert: %v", r.Files)
	}
}

func TestTuneModeConfMissingConfigIsL7(t *testing.T) {
	if m, n := tuneModeConf("/nonexistent/config.yaml"); m != "l7" || n != 0 {
		t.Fatalf("%s %d", m, n)
	}
}

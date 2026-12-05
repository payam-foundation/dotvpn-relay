package l4

import (
	"net/netip"
	"strings"
	"testing"
)

// A spec that validates must render a ruleset that only touches its own table,
// whatever the strings in it are.
func FuzzSpecRender(f *testing.F) {
	f.Add("relay", "eth0", "203.0.113.7", 443, 4443)
	f.Add("x\nflush ruleset", "eth0; drop", "::1", 0, 0)
	f.Add("a", "b", "2001:db8::1", 65535, -1)
	f.Fuzz(func(t *testing.T, table, dev, addr string, tcp, udp int) {
		a, _ := netip.ParseAddr(addr)
		s := Spec{Table: table, TCPPort: tcp, UDPPort: udp, Targets: []netip.Addr{a}, Devices: []string{dev}}
		if s.Validate() != nil {
			return
		}
		out := Render(s)
		if strings.Contains(out, "flush") || strings.Count(out, "delete table") != 1 {
			t.Fatalf("unsafe ruleset for %+v:\n%s", s, out)
		}
	})
}

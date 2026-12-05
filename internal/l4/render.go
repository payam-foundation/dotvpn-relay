package l4

import (
	"fmt"
	"net/netip"
	"sort"
	"strings"
)

// Render returns the nft ruleset for s. Applying it replaces only s.Table, in
// one transaction: the leading "table" line makes the delete idempotent on a
// host where the table does not exist yet. Render assumes Validate passed.
func Render(s Spec) string {
	v4, v6 := s.pick()
	type leg struct {
		fam   string // "ip" or "ip6"
		addr  netip.Addr
		proto string
		port  int
	}
	var legs []leg
	for _, a := range []netip.Addr{v4, v6} {
		if !a.IsValid() {
			continue
		}
		fam := "ip"
		if a.Is6() {
			fam = "ip6"
		}
		if s.TCPPort > 0 {
			legs = append(legs, leg{fam, a, "tcp", s.TCPPort})
		}
		if s.UDPPort > 0 {
			legs = append(legs, leg{fam, a, "udp", s.UDPPort})
		}
	}
	dnatTo := func(l leg) string {
		if l.fam == "ip6" {
			return fmt.Sprintf("[%s]:%d", l.addr, l.port)
		}
		return fmt.Sprintf("%s:%d", l.addr, l.port)
	}
	nfproto := map[string]string{"ip": "ipv4", "ip6": "ipv6"}

	var b strings.Builder
	w := func(format string, a ...any) { fmt.Fprintf(&b, format, a...) }
	w("table inet %s\ndelete table inet %s\n", s.Table, s.Table)
	w("table inet %s {\n", s.Table)
	if s.Offload() {
		devs := append([]string(nil), s.Devices...)
		sort.Strings(devs)
		w("\tflowtable ft {\n\t\thook ingress priority 0\n\t\tdevices = { %s }\n\t}\n", strings.Join(devs, ", "))
	}
	w("\tcounter to_node {\n\t}\n\tcounter from_node {\n\t}\n")

	w("\tchain prerouting {\n\t\ttype nat hook prerouting priority dstnat; policy accept;\n")
	for _, l := range legs {
		w("\t\tmeta nfproto %s fib daddr type local %s dport %d dnat %s to %s\n",
			nfproto[l.fam], l.proto, l.port, l.fam, dnatTo(l))
	}
	w("\t}\n")

	w("\tchain postrouting {\n\t\ttype nat hook postrouting priority srcnat; policy accept;\n")
	for _, l := range legs {
		w("\t\t%s daddr %s %s dport %d ct status dnat masquerade\n", l.fam, l.addr, l.proto, l.port)
	}
	w("\t}\n")

	w("\tchain forward {\n\t\ttype filter hook forward priority filter; policy accept;\n")
	kbytes := int64(s.RateMbps * 125) // Mbit/s -> kbyte/s
	for _, l := range legs {
		if s.Offload() {
			w("\t\t%s daddr %s %s dport %d ct state established flow add @ft\n", l.fam, l.addr, l.proto, l.port)
		}
		if kbytes > 0 {
			w("\t\t%s daddr %s %s dport %d limit rate over %d kbytes/second drop\n", l.fam, l.addr, l.proto, l.port, kbytes)
			w("\t\t%s saddr %s %s sport %d limit rate over %d kbytes/second drop\n", l.fam, l.addr, l.proto, l.port, kbytes)
		}
		w("\t\t%s daddr %s %s dport %d ct state new,established,related counter name to_node accept\n", l.fam, l.addr, l.proto, l.port)
		w("\t\t%s saddr %s %s sport %d ct state established,related counter name from_node accept\n", l.fam, l.addr, l.proto, l.port)
	}
	w("\t}\n}\n")
	return b.String()
}

// RenderRemove is the ruleset that deletes s's table and nothing else.
func RenderRemove(table string) string {
	return fmt.Sprintf("table inet %s\ndelete table inet %s\n", table, table)
}

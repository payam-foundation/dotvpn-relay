// Package l4 is the kernel fast path: one nftables table that DNATs a TCP port
// and an optional UDP port to the node, SNATs the way back, and optionally
// offloads established flows to a flowtable. There is no userspace data path.
//
// It owns exactly one table, named from the installed program name, and never
// touches any other table or flushes the ruleset. All privileged calls go
// through sys.Runner.
//
// Honest limits (also in the README): no probe resistance (the node sees the
// probes), no app-level bandwidth gate, and offloaded flows stop updating the
// nft counters, so Stats byte counts are a lower bound when Devices is set.
package l4

import (
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"sort"
	"strings"
)

// Spec describes the desired forwarding state.
type Spec struct {
	// Table is the nft table name (see TableName).
	Table string
	// TCPPort is the TCP port forwarded to the same port on the node (0 = off).
	TCPPort int
	// UDPPort is the UDP port forwarded to the same port on the node (0 = off).
	UDPPort int
	// Targets are the node's resolved addresses. Only the lowest address of
	// each family is used: DNAT to one backend keeps flows deterministic and
	// the reconciler follows DNS when it changes.
	Targets []netip.Addr
	// Devices enables flowtable offload on these interfaces (empty = off).
	Devices []string
	// RateMbps caps each forwarded direction (0 = unlimited). A cap needs
	// packets to traverse the forward chain, so it disables flowtable offload.
	RateMbps float64
}

var (
	tableRE  = regexp.MustCompile(`^[a-z_][a-z0-9_]{0,30}$`)
	deviceRE = regexp.MustCompile(`^[A-Za-z0-9_.:-]{1,15}$`)
)

// TableName turns an installed program name into a valid nft identifier, so a
// renamed (lowkey) install carries no project name and a stock install is
// stable: "dotvpn-relay" becomes "dotvpn_relay".
func TableName(prog string) string {
	n := strings.Map(func(r rune) rune {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9':
			return r
		case r >= 'A' && r <= 'Z':
			return r + 'a' - 'A'
		}
		return '_'
	}, prog)
	if n == "" || (n[0] >= '0' && n[0] <= '9') {
		n = "_" + n
	}
	if len(n) > 31 {
		n = n[:31]
	}
	return n
}

// Validate rejects anything that would render an unsafe or meaningless ruleset.
func (s Spec) Validate() error {
	if !tableRE.MatchString(s.Table) {
		return fmt.Errorf("l4: table name %q is not a valid nft identifier", s.Table)
	}
	if s.TCPPort == 0 && s.UDPPort == 0 {
		return errors.New("l4: set a tcp or udp port")
	}
	for name, p := range map[string]int{"tcp": s.TCPPort, "udp": s.UDPPort} {
		if p < 0 || p > 65535 {
			return fmt.Errorf("l4: %s port %d out of range", name, p)
		}
	}
	for _, d := range s.Devices {
		if !deviceRE.MatchString(d) {
			return fmt.Errorf("l4: device %q is not a valid interface name", d)
		}
	}
	if s.RateMbps < 0 {
		return errors.New("l4: rate must be >= 0")
	}
	for _, a := range s.Targets {
		if !a.IsValid() || a.IsUnspecified() || a.IsLoopback() || a.IsMulticast() || a.Zone() != "" {
			return fmt.Errorf("l4: target %s cannot be forwarded to", a)
		}
	}
	return nil
}

// pick returns the lowest address of each family, v4 first, unmapped and
// sorted so the same set always renders the same ruleset.
func (s Spec) pick() (v4, v6 netip.Addr) {
	as := make([]netip.Addr, 0, len(s.Targets))
	for _, a := range s.Targets {
		as = append(as, a.Unmap())
	}
	sort.Slice(as, func(i, j int) bool { return as[i].Less(as[j]) })
	for _, a := range as {
		switch {
		case a.Is4() && !v4.IsValid():
			v4 = a
		case a.Is6() && !v6.IsValid():
			v6 = a
		}
	}
	return v4, v6
}

// Offload reports whether the rendered ruleset uses a flowtable.
func (s Spec) Offload() bool { return len(s.Devices) > 0 && s.RateMbps == 0 }

// Package netprobe decides which relay mode fits a host. Probe observes only
// local facts and the one node endpoint the operator names (no third-party
// calls); Recommend is a pure function of what was observed and what the
// operator said about their threat.
package netprobe

import (
	"context"
	"fmt"
	"net"
	"strconv"
	"time"

	"github.com/payam-foundation/dotvpn-relay/internal/config"
	"github.com/payam-foundation/dotvpn-relay/internal/host"
)

// Intent is the operator's answer to the two questions the wizard asks.
type Intent struct {
	// DPI is true when the threat is deep packet inspection or active probing,
	// false when it is IP blocking only.
	DPI bool
	// HideNode is true when this host must not reveal the node's address.
	HideNode bool
	// Throughput is true when line-rate throughput matters more than stealth.
	Throughput bool
}

// Probe is what was measured against the node target.
type Probe struct {
	// TargetKnown is false when no target was probed.
	TargetKnown bool
	// TargetReachable and RTT describe a TCP connect to the node.
	TargetReachable bool
	RTT             time.Duration
	// Free reports whether a local port is free to bind, keyed "tcp:443".
	Free map[string]bool
}

// Verdict is the recommendation with its evidence.
type Verdict struct {
	Mode     string   `json:"mode"`
	Reasons  []string `json:"reasons"`
	Blockers []string `json:"blockers,omitempty"`
}

// blockers returns why the kernel path cannot run here. Any blocker forces l7.
func blockers(f host.Facts, p Probe) []string {
	var b []string
	switch {
	case !f.Linux:
		b = append(b, "not Linux: the kernel path needs nftables")
	case f.Container && !f.NetAdmin:
		b = append(b, "container without CAP_NET_ADMIN: cannot program nftables")
	case !f.Nft:
		b = append(b, "nft not installed")
	}
	if f.Linux && len(b) == 0 && f.KernelMajor > 0 && !f.KernelAtLeast(4, 18) {
		b = append(b, "kernel older than 4.18: no inet nat tables")
	}
	if p.TargetKnown && !p.TargetReachable {
		b = append(b, "node target is not reachable from this host")
	}
	return b
}

// Recommend picks a mode. DPI or hiding the node means l7 (probe resistance and
// the parked reverse tunnel are userspace-only). Blockers force l7. An operator
// who only fears IP blocking and wants throughput gets l4; one who wants both
// stealth on TCP and a fast UDP carrier gets hybrid.
func Recommend(f host.Facts, p Probe, in Intent) Verdict {
	bl := blockers(f, p)
	v := Verdict{Blockers: bl}
	switch {
	case in.HideNode:
		v.Mode = config.ModeL7
		v.Reasons = append(v.Reasons, "the node must stay hidden: only the l7 reverse tunnel keeps its address off this host")
	case len(bl) > 0:
		v.Mode = config.ModeL7
		v.Reasons = append(v.Reasons, "the kernel path is unavailable here")
	case in.DPI && in.Throughput:
		v.Mode = config.ModeHybrid
		v.Reasons = append(v.Reasons,
			"deep packet inspection is a threat: keep TCP stealthy in l7",
			"throughput matters: forward the UDP carrier in the kernel")
	case in.DPI:
		v.Mode = config.ModeL7
		v.Reasons = append(v.Reasons, "deep packet inspection is a threat: only l7 answers probes with a decoy")
	case in.Throughput:
		v.Mode = config.ModeL4
		v.Reasons = append(v.Reasons, "IP blocking is the only threat and throughput matters: the kernel path runs near line rate")
	default:
		v.Mode = config.ModeL7
		v.Reasons = append(v.Reasons, "default: l7 is the only mode with probe resistance")
	}
	if v.Mode == config.ModeHybrid && len(bl) > 0 {
		v.Mode = config.ModeL7
		v.Reasons = append(v.Reasons, "hybrid needs the kernel path, which is unavailable")
	}
	if v.Mode != config.ModeL7 {
		if f.KernelAtLeast(5, 3) {
			v.Reasons = append(v.Reasons, "flowtable offload is available on this kernel")
		}
	}
	if (v.Mode == config.ModeL7 || v.Mode == config.ModeHybrid) && p.Free != nil && !p.Free["tcp:443"] {
		v.Reasons = append(v.Reasons, "tcp 443 is already in use: free it or pick another listen port")
	}
	return v
}

// Observe measures target (host:port) from this machine. An empty target skips
// the node probes. It never reaches a third party.
func Observe(ctx context.Context, src host.Source, target string, ports []string) Probe {
	p := Probe{Free: map[string]bool{}}
	for _, k := range ports {
		proto, port := splitKey(k)
		p.Free[k] = !src.Listening(proto, port)
	}
	if target == "" {
		return p
	}
	p.TargetKnown = true
	ctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	start := time.Now()
	var d net.Dialer
	c, err := d.DialContext(ctx, "tcp", target)
	if err != nil {
		return p
	}
	_ = c.Close()
	p.TargetReachable, p.RTT = true, time.Since(start)
	return p
}

func splitKey(k string) (string, int) {
	for i := 0; i < len(k); i++ {
		if k[i] == ':' {
			n, _ := strconv.Atoi(k[i+1:])
			return k[:i], n
		}
	}
	return k, 0
}

// Table is the tradeoff summary the wizard prints before it asks.
const Table = `                      l7 (stealth)        l4 (kernel)
probe resistance      yes (decoy)         no: probes reach the node
DPI                   resists             does not resist
IP blocking           resists             resists
throughput / CPU      userspace splice    near line rate (flowtable)
hides the node        yes (reverse park)  no
bandwidth gate/caps   yes                 coarse nft limits only
needs                 any Linux           nftables, forwarding, NET_ADMIN`

// Explain renders a verdict for a terminal.
func (v Verdict) Explain() string {
	s := "recommended mode: " + v.Mode + "\n"
	for _, r := range v.Reasons {
		s += "  + " + r + "\n"
	}
	for _, b := range v.Blockers {
		s += "  ! " + b + "\n"
	}
	return s
}

// String is a one-line form for logs.
func (v Verdict) String() string {
	return fmt.Sprintf("%s (%d reasons, %d blockers)", v.Mode, len(v.Reasons), len(v.Blockers))
}

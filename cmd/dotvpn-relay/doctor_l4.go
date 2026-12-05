package main

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/payam-foundation/dotvpn-relay/internal/config"
	"github.com/payam-foundation/dotvpn-relay/internal/doctor"
	"github.com/payam-foundation/dotvpn-relay/internal/host"
	"github.com/payam-foundation/dotvpn-relay/internal/l4"
	"github.com/payam-foundation/dotvpn-relay/internal/sys"
)

// l4Env is what the kernel-path checks read; tests inject fakes.
type l4Env struct {
	Runner  sys.Runner
	Resolve l4.Resolver
	Dial    func(ctx context.Context, addr string) error
}

func realL4Env() l4Env {
	return l4Env{
		Runner: &sys.Real{},
		Resolve: func(ctx context.Context, h string) ([]netip.Addr, error) {
			return net.DefaultResolver.LookupNetIP(ctx, "ip", h)
		},
		Dial: func(ctx context.Context, addr string) error {
			var d net.Dialer
			conn, err := d.DialContext(ctx, "tcp", addr)
			if err != nil {
				return err
			}
			return conn.Close()
		},
	}
}

// l4Checks are the kernel-path findings for doctor: nft, our table, forwarding,
// conntrack headroom, target resolution and reachability, and managers that can
// shadow our rules.
func l4Checks(ctx context.Context, c *config.Config, f host.Facts, env l4Env, table string) []doctor.Check {
	var out []doctor.Check

	nft := doctor.Check{ID: "l4/nft", Detail: "nft " + f.NftVersion}
	if !f.Nft {
		nft.Severity, nft.Detail = doctor.Fail, "nft not installed"
		nft.Fix = "install nftables"
	}
	out = append(out, nft)

	tbl := doctor.Check{ID: "l4/table", Detail: "inet " + table + " installed"}
	switch ok, err := l4.Installed(ctx, env.Runner, table); {
	case err != nil:
		tbl.Severity, tbl.Detail = doctor.Warn, err.Error()
	case !ok:
		tbl.Severity, tbl.Detail = doctor.Fail, "table inet "+table+" is not installed"
		tbl.Fix = "systemctl restart " + prog() + " (the service installs it; check the journal if it stays absent)"
	}
	out = append(out, tbl)

	fwd := doctor.Check{ID: "l4/forward", Detail: "ip_forward on"}
	if !f.IPForward4 {
		fwd.Severity, fwd.Tunable = doctor.Fail, true
		fwd.Detail = "net.ipv4.ip_forward is off: forwarded traffic is dropped"
		fwd.Fix = prog() + " tune apply"
	}
	out = append(out, fwd)

	ct := doctor.Check{ID: "l4/conntrack", Detail: "unknown"}
	if f.ConntrackMax > 0 && f.ConntrackCnt >= 0 {
		pct := f.ConntrackCnt * 100 / f.ConntrackMax
		ct.Detail = fmt.Sprintf("%d of %d entries (%d%%)", f.ConntrackCnt, f.ConntrackMax, pct)
		if pct >= 80 {
			ct.Severity, ct.Tunable = doctor.Warn, true
			ct.Fix = prog() + " tune apply (raises nf_conntrack_max)"
		}
	} else {
		ct.Severity = doctor.Skip
	}
	out = append(out, ct)

	out = append(out, l4Target(ctx, c, env))

	if len(f.Firewalls) > 0 {
		out = append(out, doctor.Check{ID: "l4/firewall", Severity: doctor.Warn,
			Detail: "active: " + strings.Join(f.Firewalls, ", "),
			Fix:    "these can drop or shadow forwarded traffic: allow the relay ports in their forward policy"})
	}
	return out
}

func l4Target(ctx context.Context, c *config.Config, env l4Env) doctor.Check {
	ch := doctor.Check{ID: "l4/target"}
	rctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	var addrs []netip.Addr
	if a, err := netip.ParseAddr(c.L4.Target); err == nil {
		addrs = []netip.Addr{a}
	} else if a, err := env.Resolve(rctx, c.L4.Target); err == nil {
		addrs = a
	} else {
		ch.Severity, ch.Detail = doctor.Fail, c.L4.Target+": "+err.Error()
		ch.Fix = "the node domain must resolve from this host"
		return ch
	}
	if len(addrs) == 0 {
		ch.Severity, ch.Detail = doctor.Fail, c.L4.Target+" resolves to no address"
		return ch
	}
	ch.Detail = fmt.Sprintf("%s resolves to %d address(es)", c.L4.Target, len(addrs))
	if c.L4.TCPPort > 0 && env.Dial != nil {
		hp := net.JoinHostPort(addrs[0].String(), strconv.Itoa(c.L4.TCPPort))
		if err := env.Dial(rctx, hp); err != nil {
			ch.Severity, ch.Detail = doctor.Fail, hp+": "+err.Error()
			ch.Fix = "the node is unreachable from this host"
			return ch
		}
		ch.Detail += ", tcp " + strconv.Itoa(c.L4.TCPPort) + " reachable"
	}
	return ch
}

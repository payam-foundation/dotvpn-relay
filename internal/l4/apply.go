package l4

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"

	"github.com/payam-foundation/dotvpn-relay/internal/sys"
)

func nft(stdin string, args ...string) sys.Cmd {
	return sys.Cmd{Name: "nft", Args: args, Stdin: stdin}
}

// Apply validates s and installs its ruleset atomically. It is idempotent.
func Apply(ctx context.Context, r sys.Runner, s Spec) error {
	if err := s.Validate(); err != nil {
		return err
	}
	if v4, v6 := s.pick(); !v4.IsValid() && !v6.IsValid() {
		return fmt.Errorf("l4: no target address to forward to")
	}
	// Check first so a syntax or kernel-support problem never half-applies.
	rules := Render(s)
	if _, err := r.Run(ctx, nft(rules, "-c", "-f", "-")); err != nil {
		if !s.Offload() {
			return fmt.Errorf("l4: ruleset rejected: %w", err)
		}
		// Offload is an optimisation: a kernel without nf_flow_table still forwards.
		s.Devices = nil
		rules = Render(s)
		if _, err2 := r.Run(ctx, nft(rules, "-c", "-f", "-")); err2 != nil {
			return fmt.Errorf("l4: ruleset rejected: %w", err2)
		}
	}
	if _, err := r.Run(ctx, nft(rules, "-f", "-")); err != nil {
		return fmt.Errorf("l4: apply: %w", err)
	}
	return nil
}

// Remove deletes the table. Removing a table that is not there succeeds.
func Remove(ctx context.Context, r sys.Runner, table string) error {
	if !tableRE.MatchString(table) {
		return fmt.Errorf("l4: table name %q is not a valid nft identifier", table)
	}
	if _, err := r.Run(ctx, nft(RenderRemove(table), "-f", "-")); err != nil {
		return fmt.Errorf("l4: remove: %w", err)
	}
	return nil
}

// Counter is one nft counter.
type Counter struct {
	Packets uint64
	Bytes   uint64
}

// Stats is the kernel path's view of its own traffic.
type Stats struct {
	// Present is false when the table is not installed.
	Present bool
	// ToNode is client to node, FromNode is node to client. With flowtable
	// offload these are a lower bound.
	ToNode, FromNode Counter
	// Conntrack is the host's tracked flow count, -1 when unknown.
	Conntrack int64
}

// ReadStats reads the counters of table and the host conntrack count.
func ReadStats(ctx context.Context, r sys.Runner, table string) (Stats, error) {
	st := Stats{Conntrack: -1}
	if b, err := r.ReadFile("/proc/sys/net/netfilter/nf_conntrack_count"); err == nil {
		if n, err := strconv.ParseInt(strings.TrimSpace(string(b)), 10, 64); err == nil {
			st.Conntrack = n
		}
	}
	out, err := r.Run(ctx, sys.Cmd{Name: "nft", Args: []string{"-j", "list", "counters", "table", "inet", table}, ReadOnly: true})
	if err != nil {
		if strings.Contains(err.Error(), "No such file or directory") {
			return st, nil // table absent
		}
		return st, fmt.Errorf("l4: stats: %w", err)
	}
	counters, err := parseCounters(out)
	if err != nil {
		return st, err
	}
	st.Present = true
	st.ToNode, st.FromNode = counters["to_node"], counters["from_node"]
	return st, nil
}

func parseCounters(out []byte) (map[string]Counter, error) {
	var doc struct {
		Nftables []struct {
			Counter *struct {
				Name    string `json:"name"`
				Packets uint64 `json:"packets"`
				Bytes   uint64 `json:"bytes"`
			} `json:"counter"`
		} `json:"nftables"`
	}
	if err := json.Unmarshal(out, &doc); err != nil {
		return nil, fmt.Errorf("l4: stats: bad nft json: %w", err)
	}
	m := map[string]Counter{}
	for _, e := range doc.Nftables {
		if e.Counter != nil {
			m[e.Counter.Name] = Counter{e.Counter.Packets, e.Counter.Bytes}
		}
	}
	return m, nil
}

// Installed reports whether the table exists; doctor compares it with the config.
func Installed(ctx context.Context, r sys.Runner, table string) (bool, error) {
	_, err := r.Run(ctx, sys.Cmd{Name: "nft", Args: []string{"list", "table", "inet", table}, ReadOnly: true})
	if err != nil {
		if strings.Contains(err.Error(), "No such file or directory") {
			return false, nil
		}
		return false, err
	}
	return true, nil
}

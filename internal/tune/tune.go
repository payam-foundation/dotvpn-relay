// Package tune plans and applies the host settings the relay benefits from:
// sysctls, LimitNOFILE and, for the kernel path, RPS. Plan is pure (facts in,
// changes out). Apply writes persistent drop-ins through sys.Runner and records
// what it changed, including each sysctl's previous value, in a state file so
// Revert (and uninstall) can undo exactly that and nothing else.
package tune

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"sort"
	"strconv"
	"strings"

	"github.com/payam-foundation/dotvpn-relay/internal/host"
	"github.com/payam-foundation/dotvpn-relay/internal/sys"
)

// Change kinds.
const (
	KindSysctl = "sysctl"
	KindNofile = "nofile"
	KindRPS    = "rps"
)

// Change is one proposed edit. Have is the current value ("-1" when unknown).
type Change struct {
	Kind string `json:"kind"`
	Key  string `json:"key"` // sysctl key, "LimitNOFILE", or NIC name for rps
	Have string `json:"have"`
	Want string `json:"want"`
	Why  string `json:"why"`
	// Queues is the rx queue count an RPS change covers.
	Queues int `json:"queues,omitempty"`
}

func (c Change) String() string {
	return fmt.Sprintf("%s %s: %s -> %s (%s)", c.Kind, c.Key, c.Have, c.Want, c.Why)
}

const (
	mib16        = 16 << 20
	nofileTarget = 1 << 20
)

// Plan returns the changes that bring facts up to the targets for mode (l7, l4
// or hybrid). It never lowers a value and returns nothing on a host where the
// relay cannot write kernel settings (container without NET_ADMIN).
func Plan(f host.Facts, mode string, maxConns int) []Change {
	if !f.Linux || (f.Container && !f.NetAdmin) {
		return nil
	}
	var out []Change
	raise := func(key string, have, want int64, why string) {
		if have >= 0 && have < want {
			out = append(out, Change{Kind: KindSysctl, Key: key, Have: strconv.FormatInt(have, 10), Want: strconv.FormatInt(want, 10), Why: why})
		}
	}
	raise("net.core.somaxconn", f.Somaxconn, 4096, "accept backlog for connection bursts")
	raise("net.ipv4.tcp_max_syn_backlog", f.TCPSynBacklog, 4096, "SYN backlog under scan or flood")
	raise("net.core.netdev_max_backlog", f.NetdevBacklog, 16384, "packet queue per CPU at high pps")
	raise("net.core.rmem_max", f.RmemMax, mib16, "socket receive buffer ceiling")
	raise("net.core.wmem_max", f.WmemMax, mib16, "socket send buffer ceiling")

	if maxConns == 0 {
		maxConns = 4096
	}
	if f.Nofile >= 0 && f.Nofile < int64(maxConns)*2 {
		out = append(out, Change{Kind: KindNofile, Key: "LimitNOFILE", Have: strconv.FormatInt(f.Nofile, 10),
			Want: strconv.Itoa(nofileTarget), Why: "two descriptors per spliced session"})
	}

	if mode == "l4" || mode == "hybrid" {
		if !f.IPForward4 {
			out = append(out, Change{Kind: KindSysctl, Key: "net.ipv4.ip_forward", Have: "0", Want: "1", Why: "kernel path forwards IPv4"})
		}
		if !f.IPForward6 {
			out = append(out, Change{Kind: KindSysctl, Key: "net.ipv6.conf.all.forwarding", Have: "0", Want: "1", Why: "kernel path forwards IPv6"})
		}
		raise("net.netfilter.nf_conntrack_max", f.ConntrackMax, conntrackTarget(f.MemKB), "one entry per forwarded flow")
		if nic, ok := f.DefaultNIC(); ok && f.CPUs > 1 && nic.RxQueues >= 1 && nic.RxQueues < f.CPUs && !nic.RPS {
			out = append(out, Change{Kind: KindRPS, Key: nic.Name, Have: "off", Want: rpsMask(f.CPUs), Queues: nic.RxQueues,
				Why: fmt.Sprintf("%d rx queue(s) for %d CPUs: spread receive work", nic.RxQueues, f.CPUs)})
		}
	}
	return out
}

// conntrackTarget sizes the table at 64k entries per GiB (about 300 bytes each
// is 20 MiB per GiB), between 256k and 2M.
func conntrackTarget(memKB int64) int64 {
	t := memKB / (1 << 20) * 65536
	return min(max(t, 262144), 1<<21)
}

func rpsMask(cpus int) string {
	n := min(cpus, 64)
	if n == 64 {
		return "ffffffffffffffff"
	}
	return strconv.FormatUint(1<<uint(n)-1, 16) // #nosec G115 -- n in 2..63
}

// Paths are the files tune owns, all named after the installed program so a
// renamed (lowkey) install carries no project name.
type Paths struct {
	Sysctl, DropIn, Tmpfiles, State string
}

// PathsFor derives the file names for an installed program name.
func PathsFor(name string) Paths {
	return Paths{
		Sysctl:   "/etc/sysctl.d/90-" + name + ".conf",
		DropIn:   "/etc/systemd/system/" + name + ".service.d/tune.conf",
		Tmpfiles: "/etc/tmpfiles.d/" + name + ".conf",
		State:    "/etc/" + name + "/tune-state.json",
	}
}

// Entry remembers one sysctl we set and what it was before.
type Entry struct {
	Want string `json:"want"`
	Prev string `json:"prev"`
}

// RPS is the recorded receive-packet-steering setting of one NIC.
type RPS struct {
	Mask   string `json:"mask"`
	Queues int    `json:"queues"`
}

// State is everything Revert needs. It merges across Apply calls and keeps the
// earliest Prev, so a revert goes back to the original host, not to an
// intermediate value.
type State struct {
	Sysctl map[string]Entry `json:"sysctl,omitempty"`
	Nofile string           `json:"nofile,omitempty"`
	RPS    map[string]RPS   `json:"rps,omitempty"`
}

// Empty reports whether nothing is recorded.
func (s State) Empty() bool { return len(s.Sysctl) == 0 && s.Nofile == "" && len(s.RPS) == 0 }

// Load reads the recorded state; a missing file is an empty state.
func Load(r sys.Runner, p Paths) (State, error) {
	b, err := r.ReadFile(p.State)
	if errors.Is(err, os.ErrNotExist) {
		return State{}, nil
	}
	if err != nil {
		return State{}, err
	}
	var s State
	if err := json.Unmarshal(b, &s); err != nil {
		return State{}, fmt.Errorf("tune state %s: %w", p.State, err)
	}
	return s, nil
}

func save(r sys.Runner, p Paths, s State) error {
	b, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	return r.WriteFile(p.State, append(b, '\n'), 0o600)
}

// Apply performs changes and records them. It is idempotent: applying a plan
// computed from fresh facts twice changes nothing the second time.
func Apply(ctx context.Context, r sys.Runner, p Paths, changes []Change) error {
	if len(changes) == 0 {
		return nil
	}
	st, err := Load(r, p)
	if err != nil {
		return err
	}
	var rpsNew []string
	for _, c := range changes {
		switch c.Kind {
		case KindSysctl:
			if st.Sysctl == nil {
				st.Sysctl = map[string]Entry{}
			}
			e := st.Sysctl[c.Key]
			if e.Prev == "" {
				e.Prev = c.Have
			}
			e.Want = c.Want
			st.Sysctl[c.Key] = e
		case KindNofile:
			st.Nofile = c.Want
		case KindRPS:
			if st.RPS == nil {
				st.RPS = map[string]RPS{}
			}
			st.RPS[c.Key] = RPS{Mask: c.Want, Queues: max(c.Queues, 1)}
			rpsNew = append(rpsNew, c.Key)
		default:
			return fmt.Errorf("unknown change kind %q", c.Kind)
		}
	}
	// State first: if a later step fails, uninstall still knows what to undo.
	if err := save(r, p, st); err != nil {
		return err
	}
	if len(st.Sysctl) > 0 {
		if err := r.WriteFile(p.Sysctl, renderSysctl(st), 0o644); err != nil {
			return err
		}
		if _, err := r.Run(ctx, sys.Cmd{Name: "sysctl", Args: []string{"-q", "--load", p.Sysctl}}); err != nil {
			return err
		}
	}
	if st.Nofile != "" {
		drop := "[Service]\nLimitNOFILE=" + st.Nofile + "\n"
		if err := r.WriteFile(p.DropIn, []byte(drop), 0o644); err != nil {
			return err
		}
		if _, err := r.Run(ctx, sys.Cmd{Name: "systemctl", Args: []string{"daemon-reload"}}); err != nil {
			return err
		}
	}
	if len(st.RPS) > 0 {
		if err := r.WriteFile(p.Tmpfiles, renderTmpfiles(st), 0o644); err != nil {
			return err
		}
		for _, nic := range rpsNew {
			e := st.RPS[nic]
			for q := 0; q < e.Queues; q++ {
				if _, err := r.Run(ctx, sys.Cmd{Name: "tee", Args: []string{rxQueuesPath(nic, q)}, Stdin: e.Mask}); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

func renderSysctl(st State) []byte {
	keys := make([]string, 0, len(st.Sysctl))
	for k := range st.Sysctl {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var b strings.Builder
	b.WriteString("# managed by tune; revert with the tune revert command\n")
	for _, k := range keys {
		fmt.Fprintf(&b, "%s = %s\n", k, st.Sysctl[k].Want)
	}
	return []byte(b.String())
}

// rxQueuesPath is the sysfs file for rx queue q of nic.
func rxQueuesPath(nic string, q int) string {
	return fmt.Sprintf("/sys/class/net/%s/queues/rx-%d/rps_cpus", nic, q)
}

// renderTmpfiles persists RPS across reboots with systemd-tmpfiles "w" lines.
func renderTmpfiles(st State) []byte {
	nics := make([]string, 0, len(st.RPS))
	for n := range st.RPS {
		nics = append(nics, n)
	}
	sort.Strings(nics)
	var b strings.Builder
	b.WriteString("# managed by tune\n")
	for _, n := range nics {
		for q := 0; q < st.RPS[n].Queues; q++ {
			fmt.Fprintf(&b, "w %s - - - - %s\n", rxQueuesPath(n, q), st.RPS[n].Mask)
		}
	}
	return []byte(b.String())
}

// Revert undoes what Apply recorded: it restores each sysctl's previous value,
// removes the drop-ins and zeroes RPS. Errors do not stop the revert; they are
// joined so a half-reverted host is reported, not hidden.
func Revert(ctx context.Context, r sys.Runner, p Paths) error {
	st, err := Load(r, p)
	if err != nil {
		return err
	}
	var errs []error
	keys := make([]string, 0, len(st.Sysctl))
	for k := range st.Sysctl {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		prev := st.Sysctl[k].Prev
		if prev == "" || prev == "-1" {
			continue
		}
		if _, err := r.Run(ctx, sys.Cmd{Name: "sysctl", Args: []string{"-q", "-w", k + "=" + prev}}); err != nil {
			errs = append(errs, err)
		}
	}
	for nic, e := range st.RPS {
		for q := 0; q < e.Queues; q++ {
			if _, err := r.Run(ctx, sys.Cmd{Name: "tee", Args: []string{rxQueuesPath(nic, q)}, Stdin: "0"}); err != nil {
				errs = append(errs, err)
			}
		}
	}
	for _, f := range []string{p.Sysctl, p.Tmpfiles, p.DropIn} {
		if err := r.Remove(f); err != nil {
			errs = append(errs, err)
		}
	}
	if st.Nofile != "" {
		if _, err := r.Run(ctx, sys.Cmd{Name: "systemctl", Args: []string{"daemon-reload"}}); err != nil {
			errs = append(errs, err)
		}
	}
	if err := r.Remove(p.State); err != nil {
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

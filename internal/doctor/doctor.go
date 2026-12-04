// Package doctor runs the relay's health checks and renders one report for the
// CLI, the TUI and --json. Checks are pure functions of Inputs: everything that
// touches the host or the network is gathered by the caller (or injected), so
// the whole engine is table-testable.
package doctor

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/payam-foundation/dotvpn-relay/internal/domaincheck"
	"github.com/payam-foundation/dotvpn-relay/internal/host"
)

// Severity orders results; the zero value is OK.
type Severity int

const (
	OK Severity = iota
	Skip
	Warn
	Fail
)

func (s Severity) String() string {
	switch s {
	case OK:
		return "ok"
	case Skip:
		return "skip"
	case Warn:
		return "warn"
	default:
		return "FAIL"
	}
}

// MarshalJSON emits the lowercase name so monitors can match on it.
func (s Severity) MarshalJSON() ([]byte, error) {
	return json.Marshal(strings.ToLower(s.String()))
}

// Check is one finding.
type Check struct {
	ID       string   `json:"id"`
	Severity Severity `json:"severity"`
	Detail   string   `json:"detail"`
	Fix      string   `json:"fix,omitempty"`
	// Tunable marks a finding that `tune apply` (and so `doctor --fix`) resolves.
	Tunable bool `json:"tunable,omitempty"`
}

// Report is the ordered list of findings.
type Report struct {
	Mode   string  `json:"mode"`
	Checks []Check `json:"checks"`
}

// Worst is the highest severity present.
func (r Report) Worst() Severity {
	var w Severity
	for _, c := range r.Checks {
		if c.Severity > w {
			w = c.Severity
		}
	}
	return w
}

// Count returns how many checks have severity s.
func (r Report) Count(s Severity) int {
	n := 0
	for _, c := range r.Checks {
		if c.Severity == s {
			n++
		}
	}
	return n
}

// Tunable reports whether any finding is fixable by tune.
func (r Report) Tunable() bool {
	for _, c := range r.Checks {
		if c.Tunable && c.Severity >= Warn {
			return true
		}
	}
	return false
}

// Err is non-nil when anything failed, so the process exit code can monitor it.
func (r Report) Err() error {
	if n := r.Count(Fail); n > 0 {
		return fmt.Errorf("%d check(s) failed", n)
	}
	return nil
}

// Render writes the human report.
func (r Report) Render(w io.Writer) {
	fmt.Fprintf(w, "doctor (mode %s)\n", r.Mode)
	for _, c := range r.Checks {
		fmt.Fprintf(w, "  %-5s %s: %s\n", c.Severity, c.ID, c.Detail)
		if c.Fix != "" && c.Severity >= Warn {
			fmt.Fprintf(w, "        fix: %s\n", c.Fix)
		}
	}
	fmt.Fprintf(w, "%d ok, %d warn, %d fail\n", r.Count(OK), r.Count(Warn), r.Count(Fail))
}

// JSON writes the machine report.
func (r Report) JSON(w io.Writer) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(r)
}

// Inputs is everything the checks read.
type Inputs struct {
	Mode        string // l7, l4 or hybrid; empty means l7
	Facts       host.Facts
	Listen      string // public TCP address
	DNSListen   string // optional UDP carrier address
	Decoy       string
	AdminListen string
	MaxConns    int

	UnitState  string // systemctl is-active output
	HealthzErr error
	MetricsErr error
	Parked     int
	Active     int

	Domain domaincheck.Report

	// Listening reports a local listener ("tcp" or "udp"). Nil means unknown.
	Listening func(proto string, port int) bool
	// Dial opens and closes a TCP connection to addr. Nil skips the decoy check.
	Dial func(ctx context.Context, addr string) error

	// Extra are mode-specific providers (l4) appended after the shared checks.
	Extra []func(context.Context) []Check
}

const (
	minDiskKB     = 524288
	minSomaxconn  = 1024
	timeWaitWarn  = 50000
	fdsPerSession = 2
)

// Run executes every applicable check.
func Run(ctx context.Context, in Inputs) Report {
	if in.Mode == "" {
		in.Mode = "l7"
	}
	r := Report{Mode: in.Mode}
	add := func(c ...Check) { r.Checks = append(r.Checks, c...) }

	add(unitCheck(in), healthCheck(in))
	if in.Mode != "l4" {
		add(listenCheck(in), dnsCheck(in))
		add(decoyCheck(ctx, in))
		add(l7Tuning(in)...)
	}
	add(diskCheck(in), clockCheck(in))
	for _, f := range in.Extra {
		add(f(ctx)...)
	}
	for _, d := range in.Domain.Results {
		sev := OK
		switch {
		case d.Skipped:
			sev = Skip
		case !d.OK:
			sev = Fail
		}
		add(Check{ID: "domain/" + d.Name, Severity: sev, Detail: d.Detail})
	}
	return r
}

func unitCheck(in Inputs) Check {
	c := Check{ID: "systemd", Detail: in.UnitState}
	if !strings.HasPrefix(in.UnitState, "active") {
		c.Severity = Fail
		c.Fix = "systemctl start <unit> and journalctl -u <unit>"
	}
	return c
}

func healthCheck(in Inputs) Check {
	if in.HealthzErr != nil {
		return Check{ID: "healthz", Severity: Fail, Detail: in.HealthzErr.Error(),
			Fix: "relay is not answering on " + in.AdminListen}
	}
	if in.MetricsErr != nil {
		return Check{ID: "metrics", Severity: Fail, Detail: in.MetricsErr.Error()}
	}
	return Check{ID: "healthz", Detail: fmt.Sprintf("ok at %s, parked=%d active=%d", in.AdminListen, in.Parked, in.Active)}
}

func portOf(addr, def string) (int, error) {
	if addr == "" {
		return 0, fmt.Errorf("empty address")
	}
	p := def
	if strings.HasPrefix(addr, ":") {
		if v := strings.TrimPrefix(addr, ":"); v != "" {
			p = v
		}
	} else {
		_, v, err := net.SplitHostPort(addr)
		if err != nil {
			return 0, err
		}
		if v != "" {
			p = v
		}
	}
	return strconv.Atoi(p)
}

func listenCheck(in Inputs) Check {
	port, err := portOf(in.Listen, "443")
	if err != nil {
		return Check{ID: "listen", Severity: Fail, Detail: err.Error()}
	}
	id := "tcp " + strconv.Itoa(port)
	if in.Listening == nil {
		return Check{ID: id, Severity: Skip, Detail: "listener state unknown"}
	}
	if !in.Listening("tcp", port) {
		return Check{ID: id, Severity: Fail, Detail: "not listening (" + in.Listen + ")"}
	}
	return Check{ID: id, Detail: "listening (" + in.Listen + ")"}
}

func dnsCheck(in Inputs) Check {
	if in.DNSListen == "" {
		return Check{ID: "udp dns", Severity: Skip, Detail: "dns carrier off"}
	}
	port, err := portOf(in.DNSListen, "53")
	if err != nil {
		return Check{ID: "udp dns", Severity: Fail, Detail: err.Error()}
	}
	id := "udp " + strconv.Itoa(port)
	if in.Listening == nil {
		return Check{ID: id, Severity: Skip, Detail: "listener state unknown"}
	}
	if !in.Listening("udp", port) {
		return Check{ID: id, Severity: Fail, Detail: "not listening (" + in.DNSListen + ")"}
	}
	return Check{ID: id, Detail: "listening (" + in.DNSListen + ")"}
}

func decoyCheck(ctx context.Context, in Inputs) Check {
	if in.Decoy == "" || in.Dial == nil {
		return Check{ID: "decoy", Severity: Skip, Detail: "no external decoy configured"}
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	if err := in.Dial(ctx, in.Decoy); err != nil {
		return Check{ID: "decoy", Severity: Fail, Detail: in.Decoy + ": " + err.Error(),
			Fix: "start the decoy web server; unauthenticated visitors would see a closed port"}
	}
	return Check{ID: "decoy", Detail: in.Decoy + " accepts TCP"}
}

// l7Tuning checks the limits a userspace relay actually hits.
func l7Tuning(in Inputs) []Check {
	f := in.Facts
	var out []Check
	if f.Somaxconn >= 0 {
		c := Check{ID: "somaxconn", Detail: strconv.FormatInt(f.Somaxconn, 10)}
		if f.Somaxconn < minSomaxconn {
			c.Severity, c.Tunable = Warn, true
			c.Detail += " (accept backlog below 1024 drops bursts)"
			c.Fix = "dotvpn-relay tune apply"
		}
		out = append(out, c)
	}
	if f.Nofile >= 0 {
		maxConns := in.MaxConns
		if maxConns == 0 {
			maxConns = 4096
		}
		need := int64(maxConns) * fdsPerSession
		c := Check{ID: "nofile", Detail: fmt.Sprintf("%d open files for max_conns=%d", f.Nofile, maxConns)}
		if f.Nofile < need {
			c.Severity, c.Tunable = Warn, true
			c.Detail += fmt.Sprintf(" (needs about %d)", need)
			c.Fix = "dotvpn-relay tune apply (raises LimitNOFILE)"
		}
		out = append(out, c)
	}
	if f.TimeWait >= 0 {
		c := Check{ID: "timewait", Detail: fmt.Sprintf("%d sockets in TIME_WAIT", f.TimeWait)}
		if f.TimeWait > timeWaitWarn {
			c.Severity = Warn
			c.Fix = "port exhaustion risk; widen net.ipv4.ip_local_port_range"
		}
		out = append(out, c)
	}
	return out
}

func diskCheck(in Inputs) Check {
	switch free := in.Facts.DiskFreeKB; {
	case free < 0:
		return Check{ID: "disk", Severity: Skip, Detail: "unknown"}
	case free < minDiskKB:
		return Check{ID: "disk", Severity: Fail, Detail: fmt.Sprintf("/ has %d kB free (<512 MiB)", free)}
	default:
		return Check{ID: "disk", Detail: fmt.Sprintf("/ has %d kB free", free)}
	}
}

// clockCheck matters because the knock carries timestamps.
func clockCheck(in Inputs) Check {
	if !in.Facts.Linux {
		return Check{ID: "clock", Severity: Skip, Detail: "not linux"}
	}
	if !in.Facts.ClockSynced {
		return Check{ID: "clock", Severity: Warn, Detail: "NTP not synchronised",
			Fix: "enable time sync (timedatectl set-ntp true); knock timestamps need a sane clock"}
	}
	return Check{ID: "clock", Detail: "NTP synchronised"}
}

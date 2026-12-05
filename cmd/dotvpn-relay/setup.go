package main

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/payam-foundation/dotvpn-relay/internal/config"
	"github.com/payam-foundation/dotvpn-relay/internal/host"
	"github.com/payam-foundation/dotvpn-relay/internal/netprobe"
	"github.com/payam-foundation/dotvpn-relay/internal/sys"
	"github.com/payam-foundation/dotvpn-relay/internal/tune"
	"github.com/payam-foundation/dotvpn-wire/auth"
)

// setupOpts are the wizard's answers, from flags or prompts.
type setupOpts struct {
	Mode    string // auto, l7, l4 or hybrid
	Intent  netprobe.Intent
	Target  string // node domain for l4 and hybrid
	TCPPort int
	UDPPort int
}

// setupReport is what setup decided, printed as text or --json and recorded
// next to the config so a later reader can see an override.
type setupReport struct {
	Recommended string        `json:"recommended"`
	Mode        string        `json:"mode"`
	Override    bool          `json:"override"`
	Reasons     []string      `json:"reasons"`
	Blockers    []string      `json:"blockers,omitempty"`
	Tune        []tune.Change `json:"tune"`
}

// parseIntent turns "dpi,hide,throughput" into an Intent. Empty is none ("IP
// blocking only").
func parseIntent(s string) (netprobe.Intent, error) {
	var in netprobe.Intent
	for _, w := range strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ' ' }) {
		switch strings.ToLower(w) {
		case "ip", "none":
		case "dpi":
			in.DPI = true
		case "hide", "hide-node":
			in.HideNode = true
		case "throughput", "speed":
			in.Throughput = true
		default:
			return in, fmt.Errorf("unknown intent %q (ip, dpi, hide, throughput)", w)
		}
	}
	return in, nil
}

// decideSetup applies opts to c and returns the report. It is pure apart from
// mutating c: facts and probe come from the caller, so it is table-testable.
func decideSetup(c *config.Config, o setupOpts, f host.Facts, p netprobe.Probe) (setupReport, error) {
	v := netprobe.Recommend(f, p, o.Intent)
	rep := setupReport{Recommended: v.Mode, Mode: v.Mode, Reasons: v.Reasons, Blockers: v.Blockers}
	if m := strings.ToLower(strings.TrimSpace(o.Mode)); m != "" && m != "auto" {
		rep.Mode = m
		rep.Override = m != v.Mode
	}
	switch rep.Mode {
	case config.ModeL7, config.ModeL4, config.ModeHybrid:
	default:
		return rep, fmt.Errorf("mode must be auto, %s, %s or %s", config.ModeL7, config.ModeL4, config.ModeHybrid)
	}
	if rep.Mode != config.ModeL7 && len(v.Blockers) > 0 {
		return rep, fmt.Errorf("mode %s is not available on this host: %s", rep.Mode, strings.Join(v.Blockers, "; "))
	}
	c.Mode = rep.Mode
	if rep.Mode == config.ModeL7 {
		c.L4 = config.L4{}
	} else {
		c.L4.Target = firstNonEmpty(o.Target, c.L4.Target)
		if o.TCPPort != 0 || o.UDPPort != 0 {
			c.L4.TCPPort, c.L4.UDPPort = o.TCPPort, o.UDPPort
		}
		if rep.Mode == config.ModeHybrid {
			c.L4.TCPPort = 0 // the userspace relay owns TCP
		} else if c.L4.TCPPort == 0 && c.L4.UDPPort == 0 {
			c.L4.TCPPort = 443
		}
		if len(c.L4.Devices) == 0 && c.L4.RateMbps == 0 && f.KernelAtLeast(5, 3) {
			if nic, ok := f.DefaultNIC(); ok {
				c.L4.Devices = []string{nic.Name}
			}
		}
	}
	if rep.Mode == config.ModeL4 {
		c.DNSListen = ""
	}
	if err := c.Validate(); err != nil {
		return rep, err
	}
	rep.Tune = tune.Plan(f, rep.Mode, c.MaxConns)
	if rep.Tune == nil {
		rep.Tune = []tune.Change{}
	}
	return rep, nil
}

func firstNonEmpty(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

// asker reads wizard answers line by line.
type asker struct {
	in *bufio.Reader
	w  io.Writer
}

func (a asker) ask(q, def string) string {
	if def != "" {
		fmt.Fprintf(a.w, "%s [%s]: ", q, def)
	} else {
		fmt.Fprintf(a.w, "%s: ", q)
	}
	line, _ := a.in.ReadString('\n')
	if line = strings.TrimSpace(line); line != "" {
		return line
	}
	return def
}

func (a asker) yes(q string, def bool) bool {
	d := "n"
	if def {
		d = "y"
	}
	return strings.HasPrefix(strings.ToLower(a.ask(q+" (y/n)", d)), "y")
}

// wizard asks the two threat questions and returns an Intent.
func (a asker) wizard() netprobe.Intent {
	fmt.Fprintln(a.w, netprobe.Table)
	var in netprobe.Intent
	in.DPI = a.yes("Is deep packet inspection or active probing a threat (not only IP blocking)?", false)
	in.HideNode = a.yes("Must this host hide the node's address?", false)
	if !in.HideNode {
		in.Throughput = a.yes("Does line-rate throughput matter more than stealth?", false)
	}
	return in
}

func cmdSetup(ctx context.Context, args []string) error {
	fs, cfg := flags("setup")
	mode := fs.String("mode", "", "auto, l7, l4 or hybrid (default: ask on a terminal, else auto)")
	intent := fs.String("intent", "", "threat model: comma list of dpi, hide, throughput (empty = IP blocking only)")
	target := fs.String("target", "", "node domain for l4/hybrid")
	tcp := fs.Int("tcp-port", 0, "l4: TCP port forwarded to the node")
	udp := fs.Int("udp-port", 0, "l4/hybrid: UDP port forwarded to the node")
	decoy := fs.String("decoy", "", "l7/hybrid: host:port of a real TLS server (new config only)")
	domain := fs.String("domain", "", "hostname (new config only)")
	yes := fs.Bool("yes", false, "accept the recommendation without asking")
	asJSON := fs.Bool("json", false, "machine-readable report; implies no prompts")
	noTune := fs.Bool("no-tune", false, "do not apply host tuning")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	path := configPath(*cfg)
	interactive := isTTY(os.Stdin) && isTTY(os.Stdout) && !*yes && !*asJSON
	a := asker{bufio.NewReader(os.Stdin), os.Stdout}

	c, fresh, err := loadOrNewConfig(path, *decoy, *domain)
	if err != nil {
		return err
	}
	in, err := parseIntent(*intent)
	if err != nil {
		return err
	}
	if interactive && *mode == "" && *intent == "" {
		in = a.wizard()
	}
	tgt := firstNonEmpty(*target, c.L4.Target)
	src := host.Real()
	facts := host.Probe(ctx, src)
	probe := netprobe.Observe(ctx, src, probeTarget(tgt, *tcp, *udp), []string{"tcp:443"})

	// Pick the mode on a throwaway copy first so we can show and confirm it.
	trial := *c
	o := setupOpts{Mode: *mode, Intent: in, Target: tgt, TCPPort: *tcp, UDPPort: *udp}
	rep, err := decideSetup(&trial, o, facts, probe)
	if err != nil {
		return err
	}
	if interactive && *mode == "" {
		fmt.Print(netprobe.Verdict{Mode: rep.Recommended, Reasons: rep.Reasons, Blockers: rep.Blockers}.Explain())
		choice := a.ask("mode (l7, l4, hybrid)", rep.Recommended)
		o.Mode = choice
		if choice != config.ModeL7 && o.Target == "" {
			o.Target = a.ask("node domain", "")
		}
		trial = *c
		if rep, err = decideSetup(&trial, o, facts, probe); err != nil {
			return err
		}
	}
	if rep.Mode != config.ModeL7 && trial.L4.Target == "" {
		return errors.New("l4 and hybrid need --target (the node's domain)")
	}
	*c = trial

	if err := config.Save(path, c); err != nil {
		return err
	}
	if err := recordSetup(&sys.Real{}, filepath.Dir(path), rep); err != nil {
		return err
	}
	if !*noTune && os.Geteuid() == 0 {
		if err := tune.Apply(ctx, &sys.Real{}, tune.PathsFor(prog()), rep.Tune); err != nil {
			return err
		}
	}
	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(rep)
	}
	printSetup(os.Stdout, path, fresh, rep, *noTune || os.Geteuid() != 0)
	return nil
}

// probeTarget is the host:port observed for reachability, or "".
func probeTarget(target string, tcp, udp int) string {
	if target == "" {
		return ""
	}
	p := tcp
	if p == 0 {
		p = udp
	}
	if p == 0 {
		p = 443
	}
	return target + ":" + strconv.Itoa(p)
}

// loadOrNewConfig loads path, or builds a fresh config with a new identity.
func loadOrNewConfig(path, decoy, domain string) (*config.Config, bool, error) {
	if _, err := os.Stat(path); err == nil {
		c, err := config.Load(path)
		return c, false, err
	}
	_, priv, err := auth.GenerateKey()
	if err != nil {
		return nil, false, err
	}
	c := &config.Config{Decoy: decoy, Domain: strings.TrimSpace(domain), IdentityKey: auth.EncodeKey(ed25519.PrivateKey(priv))}
	c.Defaults()
	return c, true, nil
}

// recordSetup writes the decision next to the config. It lives in the config
// directory, so uninstall removes it with everything else.
func recordSetup(r sys.Runner, dir string, rep setupReport) error {
	b, err := json.MarshalIndent(rep, "", "  ")
	if err != nil {
		return err
	}
	return r.WriteFile(filepath.Join(dir, "setup.json"), append(b, '\n'), 0o640)
}

func printSetup(w io.Writer, path string, fresh bool, rep setupReport, tuneSkipped bool) {
	if fresh {
		fmt.Fprintln(w, "wrote a new config with a fresh identity:", path)
	} else {
		fmt.Fprintln(w, "updated", path)
	}
	fmt.Fprintf(w, "mode: %s", rep.Mode)
	if rep.Override {
		fmt.Fprintf(w, " (override: recommended %s)", rep.Recommended)
	}
	fmt.Fprintln(w)
	for _, r := range rep.Reasons {
		fmt.Fprintln(w, "  +", r)
	}
	for _, b := range rep.Blockers {
		fmt.Fprintln(w, "  !", b)
	}
	if tuneSkipped {
		fmt.Fprintf(w, "tuning not applied; run as root: %s tune apply\n", prog())
		printChanges(w, rep.Tune)
	} else {
		fmt.Fprintf(w, "tuning applied (undo: %s tune revert)\n", prog())
	}
	fmt.Fprintf(w, "next: enroll or register this relay, then systemctl restart %s\n", prog())
}

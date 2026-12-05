package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/payam-foundation/dotvpn-relay/internal/l4"
	"github.com/payam-foundation/dotvpn-relay/internal/sys"
	"github.com/payam-foundation/dotvpn-relay/internal/tune"
)

// resolvedDropIn is the systemd-resolved drop-in the installer writes to free
// UDP/53 for the DNS carrier.
const resolvedDropIn = "/etc/systemd/resolved.conf.d/99-dotvpn-dns-carrier.conf"

// step is one action of the uninstall plan. Best-effort steps (tools that may
// not exist, users that may already be gone) never fail the uninstall.
type step struct {
	Desc       string
	BestEffort bool
	Do         func(ctx context.Context) error
}

// uninstallPlan lists, in order, everything that removes this install and
// nothing else: the service, the kernel table, exactly the recorded tuning,
// the firewall ports the installer recorded, files, config and the user.
func uninstallPlan(r sys.Runner, name string) []step {
	conf := "/etc/" + name
	unit := "/etc/systemd/system/" + name + ".service"
	bin := "/usr/local/bin/" + name
	run := func(c sys.Cmd) func(context.Context) error {
		return func(ctx context.Context) error { _, err := r.Run(ctx, c); return err }
	}
	cmd := func(n string, a ...string) sys.Cmd { return sys.Cmd{Name: n, Args: a} }
	rm := func(p ...string) func(context.Context) error {
		return func(context.Context) error {
			var errs []error
			for _, f := range p {
				errs = append(errs, r.Remove(f))
			}
			return errors.Join(errs...)
		}
	}
	paths := tune.PathsFor(name)
	st, _ := tune.Load(r, paths)

	steps := []step{
		{"stop and disable " + name + ".service", true, run(cmd("systemctl", "disable", "--now", name+".service"))},
		{"remove nft table inet " + l4.TableName(name), true, func(ctx context.Context) error {
			return l4.Remove(ctx, r, l4.TableName(name))
		}},
	}
	if !st.Empty() {
		steps = append(steps, step{"revert recorded tuning (" + describeState(st) + ")", false,
			func(ctx context.Context) error { return tune.Revert(ctx, r, paths) }})
	}
	for _, p := range firewallPorts(r, conf) {
		steps = append(steps, step{"close firewall port " + p, true, func(ctx context.Context) error {
			return errors.Join(
				ignoreAbsent(run(cmd("ufw", "delete", "allow", p))(ctx)),
				ignoreAbsent(run(cmd("firewall-cmd", "-q", "--permanent", "--remove-port="+p))(ctx)))
		}})
	}
	if _, err := r.ReadFile(resolvedDropIn); err == nil {
		steps = append(steps, step{"remove the systemd-resolved stub drop-in and restart it", true, func(ctx context.Context) error {
			if err := r.Remove(resolvedDropIn); err != nil {
				return err
			}
			return run(cmd("systemctl", "restart", "systemd-resolved"))(ctx)
		}})
	}
	steps = append(steps,
		step{"remove " + unit + " and its drop-ins", false, func(ctx context.Context) error {
			return errors.Join(rm(unit)(ctx), r.RemoveAll(unit+".d"))
		}},
		step{"remove " + bin + " (and .prev, .new)", false, rm(bin, bin+".prev", bin+".new")},
	)
	if name == "dotvpn-relay" {
		steps = append(steps, step{"remove the dvrelay symlink", true, rm("/usr/local/bin/dvrelay")})
	}
	steps = append(steps,
		step{"remove " + conf + " (config, identity key, state)", false, func(context.Context) error { return r.RemoveAll(conf) }},
		step{"reload systemd", true, run(cmd("systemctl", "daemon-reload"))},
		step{"remove user and group " + name, true, func(ctx context.Context) error {
			return errors.Join(run(cmd("userdel", name))(ctx), run(cmd("groupdel", name))(ctx))
		}},
	)
	return steps
}

func describeState(s tune.State) string {
	var parts []string
	if n := len(s.Sysctl); n > 0 {
		parts = append(parts, fmt.Sprintf("%d sysctl", n))
	}
	if s.Nofile != "" {
		parts = append(parts, "LimitNOFILE")
	}
	if n := len(s.RPS); n > 0 {
		parts = append(parts, fmt.Sprintf("RPS on %d NIC", n))
	}
	return strings.Join(parts, ", ")
}

// firewallPorts reads the ports file the installer records, e.g. "443/tcp".
func firewallPorts(r sys.Runner, conf string) []string {
	b, err := r.ReadFile(conf + "/firewall.ports")
	if err != nil {
		return nil
	}
	var out []string
	for _, l := range strings.Split(string(b), "\n") {
		if l = strings.TrimSpace(l); l != "" {
			out = append(out, l)
		}
	}
	return out
}

// ignoreAbsent drops "command not found" and "not enabled" noise: a host
// without ufw or firewalld has nothing to close.
func ignoreAbsent(err error) error {
	if err == nil {
		return nil
	}
	m := err.Error()
	if strings.Contains(m, "executable file not found") || strings.Contains(m, "not running") ||
		strings.Contains(m, "Could not delete non-existent rule") {
		return nil
	}
	return err
}

// execPlan runs steps in order. A failing required step is reported and the
// rest still run, so a half-removed install is finished, not abandoned.
func execPlan(ctx context.Context, w io.Writer, steps []step) error {
	var errs []error
	for _, s := range steps {
		if err := s.Do(ctx); err != nil {
			if s.BestEffort {
				fmt.Fprintf(w, "  skip  %s: %v\n", s.Desc, err)
				continue
			}
			fmt.Fprintf(w, "  FAIL  %s: %v\n", s.Desc, err)
			errs = append(errs, err)
			continue
		}
		fmt.Fprintf(w, "  done  %s\n", s.Desc)
	}
	return errors.Join(errs...)
}

// confirm requires the operator to type the install name.
func confirm(in io.Reader, w io.Writer, name string) bool {
	fmt.Fprintf(w, "type %q to remove it: ", name)
	line, _ := bufio.NewReader(in).ReadString('\n')
	return strings.TrimSpace(line) == name
}

func cmdUninstall(ctx context.Context, args []string) error {
	fs, _ := flags("uninstall")
	yes := fs.Bool("yes", false, "do not ask for confirmation")
	dry := fs.Bool("dry-run", false, "print the plan and change nothing")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	name := prog()
	real := &sys.Real{DryRun: *dry}
	steps := uninstallPlan(real, name)
	fmt.Printf("uninstall %s will:\n", name)
	for _, s := range steps {
		fmt.Println("  -", s.Desc)
	}
	if *dry {
		fmt.Println("dry run: nothing changed")
		return nil
	}
	if os.Geteuid() != 0 {
		return errors.New("uninstall needs root")
	}
	if !*yes && !confirm(os.Stdin, os.Stdout, name) {
		return errors.New("not confirmed: nothing was removed")
	}
	if err := execPlan(ctx, os.Stdout, steps); err != nil {
		return err
	}
	fmt.Println("removed. Revoke this relay at control (DELETE /v1/admin/relays/{id}) so it stops being listed.")
	return nil
}

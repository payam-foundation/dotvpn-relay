package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/payam-foundation/dotvpn-relay/internal/config"
	"github.com/payam-foundation/dotvpn-relay/internal/host"
	"github.com/payam-foundation/dotvpn-relay/internal/sys"
	"github.com/payam-foundation/dotvpn-relay/internal/tune"
)

// tuneModeConf returns the configured mode and max_conns, or l7 defaults when
// no readable config exists yet (tune can run before setup writes one).
func tuneModeConf(path string) (string, int) {
	c, err := config.Load(path)
	if err != nil {
		return config.ModeL7, 0
	}
	return config.NormalizeMode(c.Mode), c.MaxConns
}

// planTune probes the host and plans the changes for mode.
func planTune(ctx context.Context, mode string, maxConns int) []tune.Change {
	return tune.Plan(host.Probe(ctx, host.Real()), mode, maxConns)
}

func printChanges(w io.Writer, cs []tune.Change) {
	if len(cs) == 0 {
		fmt.Fprintln(w, "nothing to change: host settings already meet the targets")
		return
	}
	for _, c := range cs {
		fmt.Fprintln(w, " ", c)
	}
}

func cmdTune(ctx context.Context, args []string) error {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" {
		fmt.Fprintf(os.Stderr, "usage: %s tune plan|apply|revert [-config PATH] [-json]\n", prog())
		return flag.ErrHelp
	}
	sub, rest := args[0], args[1:]
	fs, cfg := flags("tune " + sub)
	asJSON := fs.Bool("json", false, "machine-readable output (plan)")
	if err := fs.Parse(rest); err != nil {
		return err
	}
	path := configPath(*cfg)
	paths := tune.PathsFor(prog())
	switch sub {
	case "plan":
		mode, conns := tuneModeConf(path)
		cs := planTune(ctx, mode, conns)
		if *asJSON {
			if cs == nil {
				cs = []tune.Change{}
			}
			enc := json.NewEncoder(os.Stdout)
			enc.SetIndent("", "  ")
			return enc.Encode(cs)
		}
		fmt.Printf("tune plan (mode %s); nothing is changed\n", mode)
		printChanges(os.Stdout, cs)
		return nil
	case "apply":
		if os.Geteuid() != 0 {
			return errors.New("tune apply needs root")
		}
		mode, conns := tuneModeConf(path)
		cs := planTune(ctx, mode, conns)
		printChanges(os.Stdout, cs)
		if err := tune.Apply(ctx, &sys.Real{}, paths, cs); err != nil {
			return err
		}
		if len(cs) > 0 {
			fmt.Println("applied; recorded in", paths.State, "(undo: "+prog()+" tune revert)")
			fmt.Println("restart the service so LimitNOFILE takes effect: systemctl restart " + prog())
		}
		return nil
	case "revert":
		if os.Geteuid() != 0 {
			return errors.New("tune revert needs root")
		}
		st, err := tune.Load(&sys.Real{}, paths)
		if err != nil {
			return err
		}
		if st.Empty() {
			fmt.Println("nothing recorded: tune has not changed this host")
			return nil
		}
		if err := tune.Revert(ctx, &sys.Real{}, paths); err != nil {
			return err
		}
		fmt.Println("reverted")
		return nil
	}
	return fmt.Errorf("unknown tune command %q (plan, apply or revert)", sub)
}

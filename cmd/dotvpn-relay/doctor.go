package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"net"
	"os"
	"time"

	"github.com/payam-foundation/dotvpn-relay/internal/config"
	"github.com/payam-foundation/dotvpn-relay/internal/doctor"
	"github.com/payam-foundation/dotvpn-relay/internal/domaincheck"
	"github.com/payam-foundation/dotvpn-relay/internal/host"
	"github.com/payam-foundation/dotvpn-relay/internal/l4"
	"github.com/payam-foundation/dotvpn-relay/internal/sys"
	"github.com/payam-foundation/dotvpn-relay/internal/tune"
)

// doctorInputs gathers everything the doctor checks read: host facts, the
// local unit and metrics endpoint, and the domain DNS/TLS report.
func doctorInputs(ctx context.Context, c *config.Config) doctor.Inputs {
	src := host.Real()
	facts := host.Probe(ctx, src)
	in := doctor.Inputs{
		Mode:        config.NormalizeMode(c.Mode),
		Facts:       facts,
		Listen:      c.Listen,
		DNSListen:   c.DNSListen,
		Decoy:       c.Decoy,
		AdminListen: c.AdminListen,
		MaxConns:    c.MaxConns,
		UnitState:   unitState(ctx, prog()+".service"),
		Listening:   src.Listening,
		Dial: func(ctx context.Context, addr string) error {
			var d net.Dialer
			conn, err := d.DialContext(ctx, "tcp", addr)
			if err != nil {
				return err
			}
			return conn.Close()
		},
	}
	if c.HasL4() {
		env := realL4Env()
		in.Extra = append(in.Extra, func(ctx context.Context) []doctor.Check {
			return l4Checks(ctx, c, facts, env, l4.TableName(prog()))
		})
	}
	in.HealthzErr = pingHealthz(ctx, c.AdminListen)
	if in.HealthzErr == nil {
		in.Parked, in.Active, _, _, _, in.MetricsErr = fetchMetrics(ctx, c.AdminListen)
	}
	dctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	in.Domain = domaincheck.Check(dctx, c.CheckDomain(), c.Listen, c.DNSListen)
	return in
}

func cmdDoctor(ctx context.Context, args []string) error {
	fs, cfg := flags("doctor")
	asJSON := fs.Bool("json", false, "machine-readable report")
	fix := fs.Bool("fix", false, "apply the safe host tuning (tune apply) for findings it resolves, then re-check")
	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return nil
		}
		return err
	}
	c, err := config.Load(configPath(*cfg))
	if err != nil {
		return err
	}
	rep := doctor.Run(ctx, doctorInputs(ctx, c))
	if *fix && rep.Tunable() {
		if os.Geteuid() != 0 {
			return errors.New("doctor --fix needs root")
		}
		cs := planTune(ctx, config.NormalizeMode(c.Mode), c.MaxConns)
		if err := tune.Apply(ctx, &sys.Real{}, tune.PathsFor(prog()), cs); err != nil {
			return err
		}
		fmt.Fprintf(os.Stderr, "applied %d tune change(s); restart the service for LimitNOFILE\n", len(cs))
		rep = doctor.Run(ctx, doctorInputs(ctx, c))
	}
	if *asJSON {
		if err := rep.JSON(os.Stdout); err != nil {
			return err
		}
	} else {
		rep.Render(os.Stdout)
	}
	return rep.Err()
}

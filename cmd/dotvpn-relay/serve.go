package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"net"
	"net/http"
	"net/netip"
	"os"
	"runtime"
	"time"

	"github.com/payam-foundation/dotvpn-relay/internal/config"
	"github.com/payam-foundation/dotvpn-relay/internal/host"
	"github.com/payam-foundation/dotvpn-relay/internal/l4"
	"github.com/payam-foundation/dotvpn-relay/internal/relay"
	"github.com/payam-foundation/dotvpn-relay/internal/sys"
	"github.com/payam-foundation/dotvpn-wire/auth"
	"github.com/payam-foundation/dotvpn-wire/gate"
	"github.com/payam-foundation/dotvpn-wire/loopback"
)

func cmdRun(ctx context.Context, args []string) error {
	fs, cfg := flags("run")
	beatMode := fs.String("beat-mode", "", "override config beat_mode for this process (disabled|normal|conservative|telemetry)")
	noBeat := fs.Bool("no-beat", false, "legacy: same as -beat-mode disabled")
	if err := fs.Parse(args); err != nil {
		return err
	}
	c, err := config.Load(configPath(*cfg))
	if err != nil {
		return err
	}
	if *noBeat {
		c.BeatMode = config.BeatDisabled
	}
	if *beatMode != "" {
		if err := config.ValidateBeatMode(*beatMode); err != nil {
			return err
		}
		c.BeatMode = config.NormalizeBeatMode(*beatMode)
	}
	return serve(ctx, c)
}

func serve(ctx context.Context, c *config.Config) error {
	priv, err := auth.DecodePrivateKey(c.IdentityKey)
	if err != nil {
		return errors.New("identity_key invalid: run `" + prog() + " init`")
	}
	// No access log: the default logger writes only static lifecycle lines.
	log := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))

	adm, err := loopback.Listen(c.AdminListen)
	if err != nil {
		return err
	}
	errc := make(chan error, 3)
	var parts []source

	if c.HasL7() {
		srv, err := startL7(ctx, c, priv, errc)
		if err != nil {
			return err
		}
		parts = append(parts, func() snapshot {
			inBps, outBps := srv.BandwidthRates()
			return snapshot{Parked: srv.Parked(), Active: srv.Active(), BytesIn: srv.BytesIn(), BytesOut: srv.BytesOut(),
				Sessions: srv.Sessions(), Gate: srv.Gate().Snapshot(), InBps: inBps, OutBps: outBps, Throttled: srv.BandwidthThrottled()}
		})
	}
	if c.HasL4() {
		mon, err := startL4(ctx, c, log)
		if err != nil {
			return err
		}
		parts = append(parts, func() snapshot {
			t := mon.Totals()
			s := snapshot{BytesIn: t.BytesIn, BytesOut: t.BytesOut, Gate: gate.State{Open: true, Mbps: t.Mbps}}
			if t.Conntrack > 0 { // advisory: host-wide tracked flows stand in for members
				s.Gate.Members = int(t.Conntrack)
				s.Active = int(t.Conntrack)
			}
			bps := uint64(t.Mbps * 1e6 / 8)
			s.InBps, s.OutBps = bps, 0
			return s
		})
	}
	src := mergeSources(parts)

	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) { fmt.Fprintln(w, "ok") })
	mux.Handle("/metrics", metricsHandler(src))
	hs := &http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second, ErrorLog: slog.NewLogLogger(slog.DiscardHandler, slog.LevelError)}
	go func() { <-ctx.Done(); _ = hs.Close() }()
	go func() { _ = hs.Serve(adm) }()
	base, jitter, beatOK := config.BeatInterval(c.BeatMode)
	if beatOK && c.RelayID != "" {
		if _, err := resolveControlURL(c.ControlURL); err != nil {
			return fmt.Errorf("control_url: %w", err)
		}
		if !config.PoolLive(c.BeatMode) {
			log.Info("beat mode is telemetry-only; will not keep requires_beat relays in pools", "mode", c.BeatMode)
		}
		go beatLoop(ctx, c, priv, src, log, base, jitter)
	}
	log.Info("started", "mode", c.Mode, "beat_mode", c.BeatMode)
	select {
	case <-ctx.Done():
		// Give the l4 reconciler a moment to remove its table.
		time.Sleep(200 * time.Millisecond)
		return nil
	case err := <-errc:
		return err
	}
}

// mergeSources sums byte and flow counters and keeps the first source's gate
// (the userspace relay's, when there is one).
func mergeSources(parts []source) source {
	return func() snapshot {
		var out snapshot
		for i, p := range parts {
			s := p()
			if i == 0 {
				out = s
				continue
			}
			out.Parked += s.Parked
			out.Active += s.Active
			out.BytesIn += s.BytesIn
			out.BytesOut += s.BytesOut
			out.Sessions += s.Sessions
			out.InBps += s.InBps
			out.OutBps += s.OutBps
			out.Gate.Mbps += s.Gate.Mbps
		}
		return out
	}
}

// startL7 builds the userspace relay and its listeners.
func startL7(ctx context.Context, c *config.Config, priv ed25519.PrivateKey, errc chan<- error) (*relay.Server, error) {
	// Empty trusted_keys is allowed so a relay can listen (decoy + knock)
	// before register/enroll; pool auth rejects until keys are present.
	var pubs []ed25519.PublicKey
	for _, k := range c.TrustedKeys {
		p, err := auth.DecodePublicKey(k)
		if err != nil {
			return nil, errors.New("trusted_keys invalid")
		}
		pubs = append(pubs, p)
	}
	decoyIdle, err := config.ParseIdle(c.DecoyIdle)
	if err != nil {
		return nil, err
	}
	sessionIdle, err := config.ParseIdle(c.SessionIdle)
	if err != nil {
		return nil, err
	}
	var fallback func(net.Conn)
	if c.Decoy != "" {
		fallback = relay.ForwardTo(c.Decoy, relay.IdleOr(decoyIdle, relay.DefaultDecoyIdle))
	} else {
		cert, err := tls.LoadX509KeyPair(c.TLSCert, c.TLSKey)
		if err != nil {
			return nil, errors.New("tls_cert/tls_key unreadable")
		}
		var stop func()
		fallback, stop = relay.Builtin(cert)
		go func() { <-ctx.Done(); stop() }()
	}
	srv, err := relay.New(relay.Options{
		Identity: priv, Verifier: auth.NewVerifier(pubs...), Fallback: fallback,
		MaxConns: c.MaxConns, MaxPoolPerNode: c.MaxPoolPerNode, MaxPool: c.MaxPool,
		MaxStreams: c.MaxStreams, MaxMbps: c.MaxMbps, SessionIdle: sessionIdle,
		Bandwidth: relay.BandwidthOpts{
			IngressMbps: c.BandwidthIngressMbps, EgressMbps: c.BandwidthEgressMbps,
			AvgWindow: c.AvgWindow(), AvgCapMbps: c.BandwidthAvgCapMbps,
			ThrottleMbps: c.BandwidthThrottleMbps,
		},
	})
	if err != nil {
		return nil, err
	}
	ln, err := net.Listen("tcp", c.Listen)
	if err != nil {
		return nil, err
	}
	var pc net.PacketConn
	if c.DNSListen != "" {
		if pc, err = net.ListenPacket("udp", c.DNSListen); err != nil {
			_ = ln.Close()
			return nil, err
		}
	}
	go srv.RunGate(ctx)
	go srv.RunBandwidth(ctx)
	go func() { errc <- srv.ServeTCP(ctx, ln) }()
	if pc != nil {
		go func() { errc <- srv.ServeDNS(ctx, pc, c.Domain) }()
	}
	return srv, nil
}

// l4Spec is the desired kernel ruleset minus the resolved targets.
func l4Spec(c *config.Config) l4.Spec {
	return l4.Spec{Table: l4.TableName(prog()), TCPPort: c.L4.TCPPort, UDPPort: c.L4.UDPPort,
		Devices: c.L4.Devices, RateMbps: c.L4.RateMbps}
}

// startL4 runs the reconciler and the counter monitor. The reconciler removes
// its table when ctx ends.
func startL4(ctx context.Context, c *config.Config, log *slog.Logger) (*l4.Monitor, error) {
	if runtime.GOOS != "linux" {
		return nil, errors.New("mode " + c.Mode + " needs Linux (nftables)")
	}
	interval := time.Duration(0)
	if c.L4.ResolveInterval != "" {
		interval, _ = time.ParseDuration(c.L4.ResolveInterval) // validated in config
	}
	run := &sys.Real{}
	spec := l4Spec(c)
	if !host.Probe(ctx, host.Real()).IPForward4 {
		log.Warn("net.ipv4.ip_forward is off; forwarded traffic will not flow (run `" + prog() + " tune apply`)")
	}
	rec := &l4.Reconciler{
		Runner: run, Base: spec, Host: c.L4.Target, Interval: interval, Log: log,
		Resolve: func(ctx context.Context, h string) ([]netip.Addr, error) {
			return net.DefaultResolver.LookupNetIP(ctx, "ip", h)
		},
	}
	mon := &l4.Monitor{Runner: run, Table: spec.Table}
	go rec.Run(ctx)
	go mon.Run(ctx)
	return mon, nil
}

func beatLoop(ctx context.Context, c *config.Config, priv ed25519.PrivateKey, src source, log *slog.Logger, base, jitter time.Duration) {
	resolved, err := resolveControlURL(c.ControlURL)
	if err != nil {
		log.Warn("beat disabled: control URL invalid", "err", err)
		return
	}
	pub := auth.EncodeKey(priv.Public().(ed25519.PublicKey))
	interval := base
	if jitter > 0 {
		interval = base + time.Duration(rand.Int64N(int64(jitter)))
	}
	t := time.NewTicker(interval)
	defer t.Stop()
	send := func() {
		ts := time.Now().Unix()
		snap := src()
		parked, active := snap.Parked, snap.Active
		bytesIn, bytesOut, sessions := int64(snap.BytesIn), int64(snap.BytesOut), int64(snap.Sessions)
		gs := snap.Gate
		g := map[string]any{"open": gs.Open, "reason": gs.Reason, "members": int64(gs.Members),
			"mbps": int64(gs.Mbps), "load_pm": int64(gs.Load * 1000)}
		mode := config.NormalizeMode(c.Mode)
		msg := []byte(beatMessage(c.RelayID, parked, active, bytesIn, bytesOut, sessions, ts, gs, mode))
		sig := base64.RawURLEncoding.EncodeToString(ed25519.Sign(priv, msg))
		payload := map[string]any{
			"relay_id": c.RelayID, "public_key": pub, "version": version,
			"parked": parked, "active": active,
			"bytes_in": bytesIn, "bytes_out": bytesOut, "sessions": sessions, "gate": g,
			"timestamp": ts, "signature": sig,
		}
		if mode != config.ModeL7 {
			payload["mode"] = mode // l7 omits it: the beat stays the pre-mode format
		}
		body, _ := json.Marshal(payload)
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, resolved.JoinPath("/v1/relays/beat").String(), bytes.NewReader(body))
		if err != nil {
			return
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err := controlClient(c.ControlPin).Do(req)
		if err != nil {
			log.Warn("beat failed", "err", err)
			return
		}
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			log.Warn("beat rejected", "status", resp.StatusCode)
		}
		_ = resp.Body.Close()
	}
	send()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			send()
		}
	}
}

// beatMessage is the signed beat text. The mode suffix is only added for
// l4 and hybrid, so an l7 relay still signs the exact pre-mode format and a
// hub that predates modes keeps accepting it.
func beatMessage(id string, parked, active int, bytesIn, bytesOut, sessions, ts int64, gs gate.State, mode string) string {
	m := fmt.Sprintf("beat|%s|%s|%d|%d|%d|%d|%d|%d|gate|%t|%s|%d|%d|%d",
		id, version, parked, active, bytesIn, bytesOut, sessions, ts,
		gs.Open, gs.Reason, gs.Members, int64(gs.Mbps), int64(gs.Load*1000))
	if mode != config.ModeL7 {
		m += "|mode|" + mode
	}
	return m
}

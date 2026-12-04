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
	"os"
	"time"

	"github.com/payam-foundation/dotvpn-relay/internal/config"
	"github.com/payam-foundation/dotvpn-relay/internal/relay"
	"github.com/payam-foundation/dotvpn-wire/auth"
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
	// Empty trusted_keys is allowed so a relay can listen (decoy + knock)
	// before register/enroll; pool auth rejects until keys are present.
	var pubs []ed25519.PublicKey
	for _, k := range c.TrustedKeys {
		p, err := auth.DecodePublicKey(k)
		if err != nil {
			return errors.New("trusted_keys invalid")
		}
		pubs = append(pubs, p)
	}
	// No access log: the default logger writes only static lifecycle lines.
	log := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))

	decoyIdle, err := config.ParseIdle(c.DecoyIdle)
	if err != nil {
		return err
	}
	sessionIdle, err := config.ParseIdle(c.SessionIdle)
	if err != nil {
		return err
	}
	var fallback func(net.Conn)
	if c.Decoy != "" {
		fallback = relay.ForwardTo(c.Decoy, relay.IdleOr(decoyIdle, relay.DefaultDecoyIdle))
	} else {
		cert, err := tls.LoadX509KeyPair(c.TLSCert, c.TLSKey)
		if err != nil {
			return errors.New("tls_cert/tls_key unreadable")
		}
		var stop func()
		fallback, stop = relay.Builtin(cert)
		defer stop()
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
		return err
	}
	ln, err := net.Listen("tcp", c.Listen)
	if err != nil {
		return err
	}
	adm, err := loopback.Listen(c.AdminListen)
	if err != nil {
		return err
	}
	go srv.RunGate(ctx)
	go srv.RunBandwidth(ctx)
	errc := make(chan error, 3)
	go func() { errc <- srv.ServeTCP(ctx, ln) }()
	if c.DNSListen != "" {
		pc, err := net.ListenPacket("udp", c.DNSListen)
		if err != nil {
			return err
		}
		go func() { errc <- srv.ServeDNS(ctx, pc, c.Domain) }()
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) { fmt.Fprintln(w, "ok") })
	mux.Handle("/metrics", metricsHandler(srv))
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
		go beatLoop(ctx, c, priv, srv, log, base, jitter)
	}
	log.Info("started", "beat_mode", c.BeatMode)
	select {
	case <-ctx.Done():
		return nil
	case err := <-errc:
		return err
	}
}

func beatLoop(ctx context.Context, c *config.Config, priv ed25519.PrivateKey, srv *relay.Server, log *slog.Logger, base, jitter time.Duration) {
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
		parked := srv.Parked()
		active := srv.Active()
		bytesIn := int64(srv.BytesIn())
		bytesOut := int64(srv.BytesOut())
		sessions := int64(srv.Sessions())
		gs := srv.Gate().Snapshot()
		g := map[string]any{"open": gs.Open, "reason": gs.Reason, "members": int64(gs.Members),
			"mbps": int64(gs.Mbps), "load_pm": int64(gs.Load * 1000)}
		msg := []byte(fmt.Sprintf("beat|%s|%s|%d|%d|%d|%d|%d|%d|gate|%t|%s|%d|%d|%d",
			c.RelayID, version, parked, active, bytesIn, bytesOut, sessions, ts,
			gs.Open, gs.Reason, gs.Members, int64(gs.Mbps), int64(gs.Load*1000)))
		sig := base64.RawURLEncoding.EncodeToString(ed25519.Sign(priv, msg))
		body, _ := json.Marshal(map[string]any{
			"relay_id": c.RelayID, "public_key": pub, "version": version,
			"parked": parked, "active": active,
			"bytes_in": bytesIn, "bytes_out": bytesOut, "sessions": sessions, "gate": g,
			"timestamp": ts, "signature": sig,
		})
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

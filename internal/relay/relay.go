// Package relay is the stealth hop in a restricted country. It only listens:
// the core node dials out and parks authenticated connections here, clients
// are spliced onto them and run the session handshake with the node through
// the relay, which therefore forwards ciphertext only. The relay stores no
// secret beyond its own identity key, knows no core address, and logs no
// remote address, domain or key.
//
// Everything that is not an authenticated dotvpn peer is handed to a real
// server (see decoy.go), so probes see an ordinary website.
package relay

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"io"
	"net"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/payam-foundation/dotvpn-wire/auth"
	"github.com/payam-foundation/dotvpn-wire/dnscarrier"
	"github.com/payam-foundation/dotvpn-wire/frame"
	"github.com/payam-foundation/dotvpn-wire/gate"
	"github.com/payam-foundation/dotvpn-wire/handshake"
	"github.com/payam-foundation/dotvpn-wire/mimic"
	"github.com/payam-foundation/dotvpn-wire/transport"
	"github.com/payam-foundation/dotvpn-wire/transport/reverse"
)

// Options configure a Server.
type Options struct {
	// Identity is the relay's Ed25519 key. Nodes pin its public half.
	Identity ed25519.PrivateKey
	// Verifier checks pool tokens (auth.AudPool) against control's keys.
	Verifier *auth.Verifier
	// Fallback answers connections that are not authenticated peers.
	Fallback func(net.Conn)
	// MaxConns bounds concurrent connections. Default 4096.
	MaxConns int
	// MaxPoolPerNode and MaxPool bound parked connections. Defaults 16, 1024.
	MaxPoolPerNode, MaxPool int
	// Bandwidth caps splice traffic only (not decoy). Optional.
	Bandwidth BandwidthOpts
	// MaxStreams and MaxMbps are manual guardrails: past them a classified
	// client is told the relay is full. 0 means no manual cap. The automatic
	// layer (connection-slot pressure) is always on.
	MaxStreams int
	MaxMbps    float64
	// SessionIdle closes a spliced client session after this long without a
	// byte in either direction. 0 means DefaultSessionIdle, negative disables.
	// Parked tunnels pad and keep alive on a jittered timer (ADR-015), so
	// keep it well above their interval.
	SessionIdle time.Duration
}

// Idle defaults. The decoy default sits above nginx's 75s keepalive_timeout.
const (
	DefaultSessionIdle = 5 * time.Minute
	DefaultDecoyIdle   = 120 * time.Second
)

// IdleOr resolves an idle option: 0 is def, negative is disabled (0).
func IdleOr(v, def time.Duration) time.Duration {
	switch {
	case v == 0:
		return def
	case v < 0:
		return 0
	}
	return v
}

// Server is a relay.
type Server struct {
	o       Options
	pub     ed25519.PublicKey
	poolKey []byte
	pool    *pool
	mimic   *mimic.Server
	sem     chan struct{}
	frame   frame.Opts
	bw      *Bandwidth
	gate    *gate.Gate
	nextID  atomic.Uint64

	bytesIn  atomic.Uint64
	bytesOut atomic.Uint64
	sessions atomic.Uint64
}

// New validates o and returns a Server.
func New(o Options) (*Server, error) {
	switch {
	case len(o.Identity) != ed25519.PrivateKeySize:
		return nil, errors.New("relay: identity key required")
	case o.Verifier == nil:
		return nil, errors.New("relay: verifier required")
	case o.Fallback == nil:
		return nil, errors.New("relay: fallback required (a relay must answer probes like a real server)")
	}
	if o.MaxConns == 0 {
		o.MaxConns = 4096
	}
	if o.MaxPoolPerNode == 0 {
		o.MaxPoolPerNode = 16
	}
	if o.MaxPool == 0 {
		o.MaxPool = 1024
	}
	s := &Server{
		o:     o,
		pub:   o.Identity.Public().(ed25519.PublicKey),
		pool:  newPool(o.MaxPoolPerNode, o.MaxPool),
		sem:   make(chan struct{}, o.MaxConns),
		frame: frame.Opts{Idle: reverse.DefaultIdle},
		bw:    newBandwidth(o.Bandwidth),
		gate:  gate.New(gate.Policy{MaxStreams: o.MaxStreams, MaxMbps: o.MaxMbps, Auto: true}),
	}
	s.poolKey = reverse.PoolKnockKey(s.pub)
	s.mimic = &mimic.Server{KeysFn: s.keys}
	return s, nil
}

// keys are the knock keys accepted right now: the pool key, plus the client
// key of every node with a parked connection. A client for a node without one
// is treated as any other visitor (it gets the decoy), never an error.
func (s *Server) keys() [][]byte {
	return append([][]byte{s.poolKey}, s.pool.keys()...)
}

// Gate is the relay's admission gate, for the heartbeat and metrics.
func (s *Server) Gate() *gate.Gate { return s.gate }

// RunGate samples host and slot pressure into the gate until ctx ends.
func (s *Server) RunGate(ctx context.Context) {
	gate.RunSampler(ctx, s.gate, gate.Source{
		Bytes: func() uint64 { return s.bytesIn.Load() + s.bytesOut.Load() },
		Conns: func() float64 { return float64(len(s.sem)) / float64(cap(s.sem)) },
	})
}

// RunBandwidth samples the byte counters into the aggregate rates and the
// rolling-average soft cap until ctx ends.
func (s *Server) RunBandwidth(ctx context.Context) {
	s.bw.run(ctx, func() (uint64, uint64) { return s.bytesIn.Load(), s.bytesOut.Load() })
}

// Parked is the number of idle node connections held.
func (s *Server) Parked() int { return s.pool.count() }

// Active is the number of in-flight TCP/DNS sessions holding a concurrency slot.
func (s *Server) Active() int { return len(s.sem) }

// BytesIn is lifetime bytes read from clients (toward the node).
func (s *Server) BytesIn() uint64 { return s.bytesIn.Load() }

// BytesOut is lifetime bytes written to clients (from the node).
func (s *Server) BytesOut() uint64 { return s.bytesOut.Load() }

// Sessions is lifetime spliced client sessions (no client IPs retained).
func (s *Server) Sessions() uint64 { return s.sessions.Load() }

// BandwidthThrottled reports whether the rolling-average soft cap is engaged.
func (s *Server) BandwidthThrottled() bool { return s.bw.Throttled() }

// BandwidthRates returns approximate recent ingress/egress bytes per second.
func (s *Server) BandwidthRates() (inBps, outBps uint64) { return s.bw.Rates() }

// ServeTCP accepts until ctx ends or ln fails.
func (s *Server) ServeTCP(ctx context.Context, ln net.Listener) error {
	go func() { <-ctx.Done(); _ = ln.Close() }()
	for {
		c, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				continue
			}
			return err
		}
		if !s.acquire() {
			// Probe resistance (ADR-015): under load, still answer like a real site.
			s.o.Fallback(c)
			continue
		}
		go func() {
			defer s.release()
			s.handleTCP(c)
		}()
	}
}

func (s *Server) acquire() bool {
	select {
	case s.sem <- struct{}{}:
		return true
	default:
		return false
	}
}

func (s *Server) release() { <-s.sem }

func (s *Server) handleTCP(c net.Conn) {
	key, conn, ok := s.mimic.ClassifyKey(c)
	if !ok {
		s.o.Fallback(conn)
		return
	}
	if bytes.Equal(key, s.poolKey) {
		s.acceptPool(conn)
		return
	}
	id, ok := s.pool.nodeFor(key)
	if !ok {
		// Knock matched KeysFn at classify time, but the last parked tunnel
		// raced away. The mimic handshake already completed, so Fallback
		// (raw decoy splice) is not valid here; close the carrier.
		_ = conn.Close()
		return
	}
	rel, err := s.admit()
	if err != nil {
		// The peer proved it holds this node's knock key, so it is a real
		// client and may be told the relay is full (ADR-015).
		s.refuse(conn, key)
		return
	}
	defer rel()
	s.splice(conn, id)
}

// admit takes a gate slot. A relay sees only ciphertext, so every spliced
// session counts as its own member.
func (s *Server) admit() (func(), error) {
	return s.gate.Admit(strconv.FormatUint(s.nextID.Add(1), 10))
}

// refuse sends the signed full reply and closes. It then reads what the client
// already sent, so closing does not reset the connection before the reply lands.
func (s *Server) refuse(c net.Conn, knock []byte) {
	defer c.Close()
	if reverse.WriteFull(c, knock) != nil {
		return
	}
	_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
	_, _ = io.CopyN(io.Discard, c, 512)
}

// acceptPool authenticates a node and parks its connection. The node proves
// itself with a short-lived, control-signed pool token inside the encrypted
// channel, so nothing identifying it crosses the wire in the clear.
func (s *Server) acceptPool(c net.Conn) {
	outer, err := handshake.Respond(c, s.o.Identity, s.frame)
	if err != nil {
		_ = c.Close()
		return
	}
	_ = c.SetReadDeadline(time.Now().Add(handshake.Timeout))
	id, err := reverse.ReadAuth(outer, s.o.Verifier)
	_ = c.SetReadDeadline(time.Time{})
	if err != nil {
		_ = outer.Close()
		return
	}
	p := newParked(outer)
	if !s.pool.add(id, reverse.ClientKnockKey(s.pub, id), p) {
		_ = p.Close()
	}
}

func (s *Server) splice(client net.Conn, nodeID string) {
	p := s.pool.take(nodeID)
	if p == nil {
		_ = client.Close()
		return
	}
	s.sessions.Add(1)
	// Count only on the client side so each byte is tallied once.
	// Throttle Dot VPN splices only — decoy passthrough is untouched.
	var c net.Conn = &countingConn{Conn: client, read: &s.bytesIn, written: &s.bytesOut}
	if s.bw.enabled() {
		c = &throttledConn{
			Conn: client, bw: s.bw, read: &s.bytesIn, written: &s.bytesOut,
			ctx: context.Background(),
		}
	}
	transport.SpliceIdle(c, p, transport.SpliceOpts{Idle: IdleOr(s.o.SessionIdle, DefaultSessionIdle)})
}

// countingConn tallies Read/Write bytes into atomics (client→node = in).
type countingConn struct {
	net.Conn
	read, written *atomic.Uint64
}

func (c *countingConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 {
		c.read.Add(uint64(n))
	}
	return n, err
}

func (c *countingConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	if n > 0 {
		c.written.Add(uint64(n))
	}
	return n, err
}

var _ io.ReadWriter = (*countingConn)(nil)

// ServeDNS serves the DNS-shaped UDP carrier for zone on pc. A client names
// the node first, then runs the session handshake through the relay.
func (s *Server) ServeDNS(ctx context.Context, pc net.PacketConn, zone string) error {
	l, err := dnscarrier.Listen(pc, zone)
	if err != nil {
		return err
	}
	go func() { <-ctx.Done(); _ = l.Close(); _ = pc.Close() }()
	var wg sync.WaitGroup
	defer wg.Wait()
	for {
		c, err := l.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		if !s.acquire() {
			_ = c.Close()
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer s.release()
			_ = c.SetReadDeadline(time.Now().Add(10 * time.Second))
			id, err := reverse.ReadNodeID(c)
			_ = c.SetReadDeadline(time.Time{})
			if err != nil {
				_ = c.Close()
				return
			}
			rel, err := s.admit()
			if err != nil {
				_ = c.Close() // the DNS carrier has no knock to sign a reply with
				return
			}
			defer rel()
			s.splice(c, id)
		}()
	}
}

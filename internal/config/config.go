// Package config is the relay's YAML file. It holds the relay's own identity
// key and control's public keys; no node address, no client data.
package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/payam-foundation/dotvpn-wire/atomicfile"
	"github.com/payam-foundation/dotvpn-wire/loopback"
)

// Beat modes. Independent of ControlURL: empty ControlURL resolves to the
// production default at runtime when a mode other than disabled needs control.
const (
	BeatDisabled     = "disabled"
	BeatNormal       = "normal"       // ~45–75s; keeps requires_beat relays live
	BeatConservative = "conservative" // 1h; telemetry only
	BeatTelemetry    = "telemetry"    // 12h; telemetry only
)

// Relay modes. l7 is the userspace stealth relay (knock, decoy, splice); l4 is
// the kernel fast path (nftables DNAT); hybrid runs l7 on TCP and l4 on a
// separate UDP port.
const (
	ModeL7     = "l7"
	ModeL4     = "l4"
	ModeHybrid = "hybrid"
)

// L4 configures the kernel fast path (modes l4 and hybrid).
type L4 struct {
	// Target is the node's domain (or IP). A domain is re-resolved on
	// ResolveInterval so a node IP change needs no relay edit.
	Target string `yaml:"target,omitempty"`
	// TCPPort and UDPPort are forwarded to the same port on the node (0 = off).
	TCPPort int `yaml:"tcp_port,omitempty"`
	UDPPort int `yaml:"udp_port,omitempty"`
	// Devices enables flowtable offload on these interfaces.
	Devices []string `yaml:"devices,omitempty"`
	// ResolveInterval is a Go duration (default 1m, clamped to 10s..1h).
	ResolveInterval string `yaml:"resolve_interval,omitempty"`
	// RateMbps caps each forwarded direction; it disables flowtable offload.
	RateMbps float64 `yaml:"rate_mbps,omitempty"`
}

// Config is the relay's YAML file.
type Config struct {
	// Mode is l7 (default), l4 or hybrid.
	Mode string `yaml:"mode,omitempty"`
	// L4 is read in modes l4 and hybrid.
	L4 L4 `yaml:"l4,omitempty"`
	// Listen is the public TCP address. Default ":443".
	Listen string `yaml:"listen"`
	// Domain is the hostname used as TLS SNI on :443 and as the DNS carrier
	// zone when DNSListen is set. Set by enroll/register from control (or -domain).
	Domain string `yaml:"domain,omitempty"`
	// DNSListen enables the DNS-shaped UDP carrier (e.g. ":53"); the zone is Domain.
	DNSListen string `yaml:"dns_listen"`
	// IdentityKey is the relay's base64url Ed25519 private key.
	IdentityKey string `yaml:"identity_key"`
	// TrustedKeys are control's public keys; set by `enroll` or `register`.
	TrustedKeys []string `yaml:"trusted_keys"`
	// RelayID is assigned by control. Name is set on open registration.
	RelayID string `yaml:"relay_id,omitempty"`
	Name    string `yaml:"name,omitempty"`
	// ControlURL is an optional override of the control plane API. Empty means
	// use the built-in default (ctrl.dotvpn.org/api) when beats or profile need
	// it. It is not a beat switch — see BeatMode.
	ControlURL string `yaml:"control_url,omitempty"`
	ControlPin string `yaml:"control_pin,omitempty"`
	// BeatMode is disabled|normal|conservative|telemetry. Default disabled.
	// Legacy configs with control_url set and beat_mode omitted migrate to normal.
	BeatMode string `yaml:"beat_mode,omitempty"`
	// Decoy is host:port of a real TLS server that answers everything that is
	// not a dotvpn peer (a stock nginx on this host is the best choice).
	// Alternatively TLSCert and TLSKey enable a built-in TLS web server.
	Decoy   string `yaml:"decoy"`
	TLSCert string `yaml:"tls_cert"`
	TLSKey  string `yaml:"tls_key"`
	// AdminListen serves /healthz and /metrics. Loopback or unix socket only.
	AdminListen string `yaml:"admin_listen"`
	MaxConns    int    `yaml:"max_conns"`
	// MaxStreams and MaxMbps are manual admission guardrails: past them the
	// relay tells new clients it is full (0 = no manual cap).
	MaxStreams int     `yaml:"max_streams,omitempty"`
	MaxMbps    float64 `yaml:"max_mbps,omitempty"`
	// MaxPoolPerNode / MaxPool bound parked reverse tunnels (0 = package defaults 16 / 1024).
	MaxPoolPerNode int `yaml:"max_pool_per_node"`
	MaxPool        int `yaml:"max_pool"`
	// BandwidthIngressMbps / BandwidthEgressMbps cap splice traffic (0 = unlimited).
	// Ingress = peer→relay (toward node); egress = relay→peer (from node).
	BandwidthIngressMbps float64 `yaml:"bandwidth_ingress_mbps,omitempty"`
	BandwidthEgressMbps  float64 `yaml:"bandwidth_egress_mbps,omitempty"`
	// Optional rolling-average soft cap: when average Mbps over BandwidthAvgWindow
	// exceeds BandwidthAvgCapMbps, sustained rates are limited to BandwidthThrottleMbps.
	BandwidthAvgWindow    string  `yaml:"bandwidth_avg_window,omitempty"`
	BandwidthAvgCapMbps   float64 `yaml:"bandwidth_avg_cap_mbps,omitempty"`
	BandwidthThrottleMbps float64 `yaml:"bandwidth_throttle_mbps,omitempty"`
	// DecoyIdle and SessionIdle are idle timeouts for decoy passthrough and
	// spliced sessions (Go durations). Empty = built-in default (2m, 5m); "0" = off.
	DecoyIdle   string `yaml:"decoy_idle,omitempty"`
	SessionIdle string `yaml:"session_idle,omitempty"`
}

// ParseIdle turns an idle setting into a relay option: empty is 0 (default),
// "0" is negative (off), else the duration.
func ParseIdle(s string) (time.Duration, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return 0, nil
	}
	d, err := time.ParseDuration(s)
	if err != nil || d < 0 {
		return 0, fmt.Errorf("%q must be a duration like 2m, or 0 to disable", s)
	}
	if d == 0 {
		return -1, nil
	}
	return d, nil
}

// Defaults fills unset fields without overwriting user values, then migrates
// legacy beat-via-control_url configs.
func (c *Config) Defaults() {
	if c.Listen == "" {
		c.Listen = ":443"
	}
	if c.AdminListen == "" {
		c.AdminListen = "127.0.0.1:9101"
	}
	c.Mode = NormalizeMode(c.Mode)
	c.migrateBeatMode()
	if c.BeatMode == "" {
		c.BeatMode = BeatDisabled
	}
}

func (c *Config) migrateBeatMode() {
	if c.BeatMode != "" {
		return
	}
	// Pre-beat_mode: a stored control_url meant beats were enabled.
	if strings.TrimSpace(c.ControlURL) != "" {
		c.BeatMode = BeatNormal
	}
}

// NormalizeMode returns the canonical mode; empty is l7.
func NormalizeMode(m string) string {
	m = strings.ToLower(strings.TrimSpace(m))
	if m == "" {
		return ModeL7
	}
	return m
}

// HasL7 reports whether the userspace relay runs.
func (c *Config) HasL7() bool { return c.Mode == "" || c.Mode == ModeL7 || c.Mode == ModeHybrid }

// HasL4 reports whether the kernel path runs.
func (c *Config) HasL4() bool { return c.Mode == ModeL4 || c.Mode == ModeHybrid }

// CheckDomain is the hostname used for live DNS/TLS checks.
func (c *Config) CheckDomain() string {
	return strings.TrimSpace(c.Domain)
}

// Validate fails at startup on an exposed admin address or inconsistent decoy/TLS/DNS settings.
func (c *Config) Validate() error {
	if err := loopback.Check(c.AdminListen); err != nil {
		return fmt.Errorf("admin_listen: %w", err)
	}
	switch NormalizeMode(c.Mode) {
	case ModeL7, ModeL4, ModeHybrid:
	default:
		return fmt.Errorf("mode must be %s, %s or %s", ModeL7, ModeL4, ModeHybrid)
	}
	if c.HasL7() {
		if (c.Decoy == "") == (c.TLSCert == "") {
			return errors.New("set exactly one of decoy (host:port of a real TLS server) or tls_cert+tls_key")
		}
		if (c.TLSCert == "") != (c.TLSKey == "") {
			return errors.New("tls_cert and tls_key go together")
		}
		if c.DNSListen != "" && strings.TrimSpace(c.Domain) == "" {
			return errors.New("dns_listen requires domain (carrier zone)")
		}
	} else if c.DNSListen != "" {
		return errors.New("dns_listen needs a userspace listener: not available in mode l4")
	}
	if c.HasL4() {
		if err := c.validateL4(); err != nil {
			return err
		}
	}
	if c.MaxConns < 0 {
		return errors.New("max_conns must be >= 0 (0 keeps the default)")
	}
	if c.MaxStreams < 0 || c.MaxMbps < 0 {
		return errors.New("max_streams and max_mbps must be >= 0 (0 = no manual cap)")
	}
	if c.MaxPoolPerNode < 0 {
		return errors.New("max_pool_per_node must be >= 0 (0 keeps the default)")
	}
	if c.MaxPool < 0 {
		return errors.New("max_pool must be >= 0 (0 keeps the default)")
	}
	if err := ValidateBeatMode(c.BeatMode); err != nil {
		return err
	}
	for name, v := range map[string]string{"decoy_idle": c.DecoyIdle, "session_idle": c.SessionIdle} {
		if _, err := ParseIdle(v); err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
	}
	if c.BandwidthIngressMbps < 0 || c.BandwidthEgressMbps < 0 {
		return errors.New("bandwidth_*_mbps must be >= 0 (0 = unlimited)")
	}
	if c.BandwidthAvgCapMbps < 0 || c.BandwidthThrottleMbps < 0 {
		return errors.New("bandwidth_avg_cap_mbps and bandwidth_throttle_mbps must be >= 0")
	}
	if c.BandwidthAvgWindow != "" {
		d, err := time.ParseDuration(c.BandwidthAvgWindow)
		if err != nil || d <= 0 {
			return errors.New("bandwidth_avg_window must be a positive duration (e.g. 24h)")
		}
		if c.BandwidthAvgCapMbps <= 0 || c.BandwidthThrottleMbps <= 0 {
			return errors.New("bandwidth_avg_window requires bandwidth_avg_cap_mbps and bandwidth_throttle_mbps > 0")
		}
	} else if c.BandwidthAvgCapMbps > 0 || c.BandwidthThrottleMbps > 0 {
		return errors.New("bandwidth_avg_cap_mbps/throttle require bandwidth_avg_window")
	}
	return nil
}

var hostRE = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$`)

func (c *Config) validateL4() error {
	l := c.L4
	if l.Target == "" {
		return errors.New("l4.target (the node's domain) is required in mode " + NormalizeMode(c.Mode))
	}
	if _, err := netip.ParseAddr(l.Target); err != nil && (len(l.Target) > 253 || !hostRE.MatchString(l.Target)) {
		return errors.New("l4.target must be a hostname or IP without a port")
	}
	for name, p := range map[string]int{"tcp_port": l.TCPPort, "udp_port": l.UDPPort} {
		if p < 0 || p > 65535 {
			return fmt.Errorf("l4.%s out of range", name)
		}
	}
	if l.TCPPort == 0 && l.UDPPort == 0 {
		return errors.New("l4 needs tcp_port or udp_port")
	}
	if l.RateMbps < 0 {
		return errors.New("l4.rate_mbps must be >= 0")
	}
	for _, d := range l.Devices {
		if d == "" || len(d) > 15 || strings.ContainsAny(d, " \t\n;{},\"/") {
			return fmt.Errorf("l4.devices: %q is not an interface name", d)
		}
	}
	if l.ResolveInterval != "" {
		if d, err := time.ParseDuration(l.ResolveInterval); err != nil || d <= 0 {
			return errors.New("l4.resolve_interval must be a positive duration like 1m")
		}
	}
	if NormalizeMode(c.Mode) == ModeHybrid {
		if l.UDPPort == 0 {
			return errors.New("hybrid needs l4.udp_port: the userspace relay owns TCP")
		}
		if l.TCPPort != 0 {
			return errors.New("hybrid: l4.tcp_port would overlap the userspace listener; use l4.udp_port only")
		}
		if c.DNSListen != "" {
			if p, ok := portOf(c.DNSListen); ok && p == l.UDPPort {
				return fmt.Errorf("l4.udp_port %d overlaps dns_listen", p)
			}
		}
	}
	return nil
}

// portOf returns the port of a listen address like ":443" or "0.0.0.0:53".
func portOf(addr string) (int, bool) {
	i := strings.LastIndex(addr, ":")
	if i < 0 {
		return 0, false
	}
	p, err := strconv.Atoi(addr[i+1:])
	return p, err == nil
}

// ValidateBeatMode accepts the known modes (empty is allowed before Defaults).
func ValidateBeatMode(mode string) error {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "", BeatDisabled, BeatNormal, BeatConservative, BeatTelemetry:
		return nil
	default:
		return fmt.Errorf("beat_mode must be %s, %s, %s, or %s",
			BeatDisabled, BeatNormal, BeatConservative, BeatTelemetry)
	}
}

// NormalizeBeatMode returns the canonical mode string.
func NormalizeBeatMode(mode string) string {
	m := strings.ToLower(strings.TrimSpace(mode))
	if m == "" {
		return BeatDisabled
	}
	return m
}

// BeatInterval returns the base interval and jitter window for mode.
// Normal stays under core's 90s stale window. Conservative/telemetry are
// telemetry-only and will not keep requires_beat relays in pools.
func BeatInterval(mode string) (base, jitter time.Duration, ok bool) {
	switch NormalizeBeatMode(mode) {
	case BeatNormal:
		return 45 * time.Second, 30 * time.Second, true
	case BeatConservative:
		return time.Hour, 5 * time.Minute, true
	case BeatTelemetry:
		return 12 * time.Hour, time.Hour, true
	default:
		return 0, 0, false
	}
}

// PoolLive reports whether mode is intended to keep requires_beat relays live.
func PoolLive(mode string) bool {
	return NormalizeBeatMode(mode) == BeatNormal
}

// AvgWindow parses BandwidthAvgWindow or returns 0 when unset.
func (c *Config) AvgWindow() time.Duration {
	if c.BandwidthAvgWindow == "" {
		return 0
	}
	d, err := time.ParseDuration(c.BandwidthAvgWindow)
	if err != nil {
		return 0
	}
	return d
}

// removedKeys are top-level keys that earlier releases wrote and that no
// longer exist. Load ignores them so an upgrade never fails to start; any
// other unknown key is still an error.
var removedKeys = []string{"dns_zone", "sni"}

func dropRemovedKeys(b []byte) ([]byte, error) {
	var m map[string]any
	if err := yaml.Unmarshal(b, &m); err != nil || m == nil {
		return b, nil // let the strict decoder report the real error
	}
	found := false
	for _, k := range removedKeys {
		if _, ok := m[k]; ok {
			delete(m, k)
			found = true
		}
	}
	if !found {
		return b, nil
	}
	return yaml.Marshal(m)
}

// Load reads, defaults and validates path; unknown keys are an error.
func Load(path string) (*Config, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	b, err = dropRemovedKeys(b)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	var c Config
	dec := yaml.NewDecoder(bytes.NewReader(b))
	dec.KnownFields(true)
	if err := dec.Decode(&c); err != nil && !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	c.Defaults()
	c.BeatMode = NormalizeBeatMode(c.BeatMode)
	if err := c.Validate(); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return &c, nil
}

// Save writes atomically, then sets mode 0640 (group-readable so a service
// user can read a root-owned file; never world-readable). When path already
// exists, uid/gid are preserved so root CLI/TUI edits do not lock out the
// service account.
func Save(path string, c *Config) error {
	c.BeatMode = NormalizeBeatMode(c.BeatMode)
	b, err := yaml.Marshal(c)
	if err != nil {
		return err
	}
	var uid, gid int = -1, -1
	if st, err := os.Stat(path); err == nil {
		if sys, ok := st.Sys().(*syscall.Stat_t); ok {
			uid, gid = int(sys.Uid), int(sys.Gid)
		}
	}
	if err := atomicfile.Write(path, b, 0o750); err != nil {
		return err
	}
	if err := os.Chmod(path, 0o640); err != nil {
		return err
	}
	if uid >= 0 && gid >= 0 {
		_ = os.Chown(path, uid, gid)
	}
	return nil
}

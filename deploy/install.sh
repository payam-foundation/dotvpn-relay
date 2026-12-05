#!/usr/bin/env bash
# Relay installer (native systemd).
#
# Non-interactive (safe for curl|bash; pass all required flags):
#   curl -fsSL …/deploy/install.sh | sudo ENROLL_TOKEN=… bash -s -- --decoy 127.0.0.1:8443
#     (token loads listen/domain/dns from control; pass --listen/--domain to override)
#   curl -fsSL …/deploy/install.sh | sudo bash -s -- --register --domain relay.example.com \
#     --decoy 127.0.0.1:8443 --listen PUBLIC_IP:443
#
# Interactive (download first so stdin is a TTY):
#   curl -fsSL …/deploy/install.sh -o install.sh && sudo bash install.sh
#
# Flags: --control DOMAIN   control domain (default ctrl.dotvpn.org). Full
#                           https://…/api URLs are accepted and normalized.
#        --register         community self-registration (no admin token; needs --domain)
#        --donate           list this community relay publicly after registration
#        --email ADDRESS    operator notification email (community registration)
#        --domain HOST      hostname (TLS SNI and DNS carrier zone when enabled;
#                           required with --register; recommended with curated enroll)
#        --pin PIN          base64 SHA-256 SPKI pin for a self-signed control
#        --decoy HOST:PORT  your real TLS web server (required unless --setup-decoy)
#        --setup-decoy      guided system Caddy/nginx on loopback for --domain
#        --mode MODE        auto|l7|l4|hybrid (default l7). l4 forwards in the kernel (nftables)
#                           to --target; hybrid keeps TCP in userspace and forwards UDP.
#                           auto asks \`setup\` to pick from this host and the threat model.
#        --target DOMAIN    l4/hybrid: the node's domain (resolved continuously)
#        --tcp-port N       l4: TCP port forwarded to the node (default 443)
#        --udp-port N       l4/hybrid: UDP (WireGuard carrier) port forwarded to the node
#        --intent LIST      auto: threat model, comma list of dpi,hide,throughput
#        --listen ADDR      public listen address (host:port or :port; default PUBLIC_IP:443)
#        --dns-carrier      enable the DNS carrier on :53 (zone = --domain; off by default)
#        --require-dns      fail if --domain does not resolve to this host
#        --init-only        install binary+config without enroll/register/start
#        --lowkey           neutral build; every name derives from --name (see ADR-017)
#        --name N           lowkey install name (random if omitted, printed at the end)
#        --quiet-logs       journald LogLevelMax=warning for the unit
#        --beat-mode MODE   disabled|normal|conservative|telemetry
#                           (curated default disabled; community default normal)
#        --no-beat          same as --beat-mode disabled
#        --store-control    curated: persist --control as control_url override
#        --bw-ingress Mbps  app-level ingress cap (peer→relay; 0=unlimited)
#        --bw-egress Mbps   app-level egress cap (relay→peer; 0=unlimited)
#        --max-streams N    refuse new sessions past N live ones (0=no manual cap)
#        --max-mbps Mbps    refuse new sessions past this total rate (0=no manual cap)
#        --bw-avg-cap Mbps  24h average soft-cap (requires --bw-throttle)
#        --bw-throttle Mbps sustained Mbps when 24h average soft-cap engages
#        --version vX.Y.Z   release to install (default latest)
#        --from-dir DIR     use binaries and checksums.txt from DIR instead of downloading
#        --token-stdin      read the enrollment token from stdin (else ENROLL_TOKEN, else a prompt)
#        --non-interactive  never prompt (implied when stdin is not a TTY or CI is set)
#        --fix-resolved    disable systemd-resolved DNSStubListener (free UDP/53)
#        --skip-dns-carrier disable DNS carrier when UDP/53 conflicts (non-interactive)
#        --create-swap      create a 1GiB /swapfile when none exists
#        --no-swap          do not create swap (default in non-interactive)
#        --setup-firewall   enable ufw (if present) and open relay ports
#        --setup-fail2ban   install fail2ban with SSH jail only (not 443)
#        --purge-firewall   deprecated no-op: --uninstall always closes recorded ports
#        --upgrade | --rollback | --uninstall | --no-start | --no-firewall
# Prefer: download the script, inspect it, then run. Checksums authenticate the
# binary only relative to checksums.txt; when cosign is installed (or
# REQUIRE_COSIGN=1), the installer verifies checksums.txt.sigstore.json.
# Upgrade, rollback and uninstall need the same --lowkey/--name as the install.
# Control URL and beat mode are independent. Curated enroll defaults to no
# control_url override + beat disabled (ADR-012). Community register stores
# control_url and defaults beat_mode=normal for pool liveness.
# Decoy is the operator's real site (ADR-016/017). --setup-decoy may install a
# system Caddy/nginx for the operator domain; Caddy is never embedded in the binary.
set -euo pipefail

REPO="${RELAY_REPO:-payam-foundation/dotvpn-relay}"
CONTROL_DOMAIN="ctrl.dotvpn.org"
CONTROL_MOUNT="/api"
CONTROL="https://${CONTROL_DOMAIN}${CONTROL_MOUNT}"
PIN="" DECOY="" LISTEN="" DOMAIN="" EMAIL="" REGISTER=0 DONATE=0
DNS_CARRIER=0 DNS_CARRIER_SET=0
BEAT_MODE="" BEAT_MODE_SET=0 STORE_CONTROL=0
BW_INGRESS="" BW_EGRESS="" BW_AVG_CAP="" BW_THROTTLE="" MAX_STREAMS="" MAX_MBPS=""
LOWKEY=0 NAME="" QUIET=0
VERSION=latest FROM_DIR="" TOKEN_STDIN=0 ACTION=install START=1 FIREWALL=1
NONINTERACTIVE=0 LISTEN_SET=0 REGISTER_SET=0 CONTROL_SET=0
SETUP_DECOY=0 REQUIRE_DNS=0 INIT_ONLY=0
FIX_RESOLVED=0 SKIP_DNS_CARRIER=0 CREATE_SWAP=0 NO_SWAP=0
SETUP_FIREWALL=0 SETUP_FAIL2BAN=0
MODE="" TARGET="" TCP_PORT="" UDP_PORT="" INTENT=""
DECOY_SITE_ROOT=""

log() { printf '\033[1;32m==>\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33mwarning:\033[0m %s\n' "$*" >&2; }
die() { printf '\033[1;31merror:\033[0m %s\n' "$*" >&2; exit 1; }
usage() { sed -n '2,/^set -euo/p' "${BASH_SOURCE[0]}" 2>/dev/null | sed '$d' | sed 's/^# \{0,1\}//' || true; }

# Accepts a bare domain or https URL; always builds https://DOMAIN/api.
set_control_domain() {
  local raw host
  raw=$(printf '%s' "$1" | tr '[:upper:]' '[:lower:]' | sed 's|^https\?://||; s|/.*||; s|:.*||; s/[[:space:]]//g')
  host=$raw
  printf '%s' "$host" | grep -Eq '^[a-z0-9]([a-z0-9.-]*[a-z0-9])?\.[a-z]{2,}$' \
    || die "control domain looks invalid: $1 (want example.com)"
  CONTROL_DOMAIN=$host
  CONTROL="https://${CONTROL_DOMAIN}${CONTROL_MOUNT}"
}

need() { [ $# -ge 2 ] || die "$1 needs a value"; }
while [ $# -gt 0 ]; do
  case "$1" in
    --control) need "$@"; set_control_domain "$2"; CONTROL_SET=1; shift 2 ;;
    --register) REGISTER=1; REGISTER_SET=1; shift ;;
    --donate) DONATE=1; shift ;;
    --email) need "$@"; EMAIL=$2; shift 2 ;;
    --domain) need "$@"; DOMAIN=$2; shift 2 ;;
    --dns-carrier) DNS_CARRIER=1; DNS_CARRIER_SET=1; shift ;;
    --pin) need "$@"; PIN=$2; shift 2 ;;
    --decoy) need "$@"; DECOY=$2; shift 2 ;;
    --setup-decoy) SETUP_DECOY=1; shift ;;
    --mode) need "$@"; MODE=$2; shift 2 ;;
    --target) need "$@"; TARGET=$2; shift 2 ;;
    --tcp-port) need "$@"; TCP_PORT=$2; shift 2 ;;
    --udp-port) need "$@"; UDP_PORT=$2; shift 2 ;;
    --intent) need "$@"; INTENT=$2; shift 2 ;;
    --listen) need "$@"; LISTEN=$2; LISTEN_SET=1; shift 2 ;;
    --require-dns) REQUIRE_DNS=1; shift ;;
    --init-only) INIT_ONLY=1; START=0; shift ;;
    --lowkey) LOWKEY=1; shift ;;
    --name) need "$@"; NAME=$2; shift 2 ;;
    --quiet-logs) QUIET=1; shift ;;
    --beat-mode) need "$@"; BEAT_MODE=$2; BEAT_MODE_SET=1; shift 2 ;;
    --no-beat) BEAT_MODE=disabled; BEAT_MODE_SET=1; shift ;;
    --store-control) STORE_CONTROL=1; shift ;;
    --bw-ingress) need "$@"; BW_INGRESS=$2; shift 2 ;;
    --bw-egress) need "$@"; BW_EGRESS=$2; shift 2 ;;
    --max-streams) need "$@"; MAX_STREAMS=$2; shift 2 ;;
    --max-mbps) need "$@"; MAX_MBPS=$2; shift 2 ;;
    --bw-avg-cap) need "$@"; BW_AVG_CAP=$2; shift 2 ;;
    --bw-throttle) need "$@"; BW_THROTTLE=$2; shift 2 ;;
    --version) need "$@"; VERSION=$2; shift 2 ;;
    --from-dir) need "$@"; FROM_DIR=$2; shift 2 ;;
    --token-stdin) TOKEN_STDIN=1; shift ;;
    --non-interactive) NONINTERACTIVE=1; shift ;;
    --fix-resolved) FIX_RESOLVED=1; shift ;;
    --skip-dns-carrier) SKIP_DNS_CARRIER=1; shift ;;
    --create-swap) CREATE_SWAP=1; shift ;;
    --no-swap) NO_SWAP=1; shift ;;
    --setup-firewall) SETUP_FIREWALL=1; shift ;;
    --setup-fail2ban) SETUP_FAIL2BAN=1; shift ;;
    --purge-firewall) warn "--purge-firewall is a no-op: uninstall always closes recorded ports"; shift ;;
    --upgrade) ACTION=upgrade; shift ;;
    --rollback) ACTION=rollback; shift ;;
    --uninstall) ACTION=uninstall; shift ;;
    --no-start) START=0; shift ;;
    --no-firewall) FIREWALL=0; shift ;;
    -h|--help) usage; exit 0 ;;
    *) die "unknown flag: $1" ;;
  esac
done
[ "$CREATE_SWAP" -eq 1 ] && [ "$NO_SWAP" -eq 1 ] && die "--create-swap and --no-swap conflict"
[ "$FIX_RESOLVED" -eq 1 ] && [ "$SKIP_DNS_CARRIER" -eq 1 ] && die "--fix-resolved and --skip-dns-carrier conflict"
case "$MODE" in
  ""|auto|l7|l4|hybrid) ;;
  *) die "invalid --mode: $MODE (want auto|l7|l4|hybrid)" ;;
esac
case "$MODE" in
  l4|hybrid) [ -n "$TARGET" ] || die "--mode $MODE needs --target DOMAIN (the node)" ;;
esac
[ "$MODE" != l4 ] || [ "$DNS_CARRIER" -eq 0 ] || die "--dns-carrier needs a userspace listener: not available with --mode l4"

[ "$(id -u)" -eq 0 ] || die "run as root (sudo)"
[ "$(uname -s)" = Linux ] || die "the installer supports Linux only"
command -v systemctl >/dev/null || die "systemd is required (use Docker for a standard install without it)"

# Piped curl|bash has non-TTY stdin — never prompt.
if [ ! -t 0 ] || [ -n "${CI:-}" ]; then
  NONINTERACTIVE=1
fi

detect_public_ip() {
  local ip=""
  if command -v ip >/dev/null; then
    ip=$(ip -4 route get 1.1.1.1 2>/dev/null | awk '{for (i=1;i<=NF;i++) if ($i=="src") {print $(i+1); exit}}')
  fi
  if [ -z "$ip" ] && command -v hostname >/dev/null; then
    ip=$(hostname -I 2>/dev/null | awk '{print $1}')
  fi
  case "$ip" in
    ""|127.*|10.*|192.168.*|172.1[6-9].*|172.2[0-9].*|172.3[0-1].*|169.254.*) printf '' ;;
    *) printf '%s' "$ip" ;;
  esac
}

detect_any_ipv4() {
  local ip=""
  if command -v ip >/dev/null; then
    ip=$(ip -4 route get 1.1.1.1 2>/dev/null | awk '{for (i=1;i<=NF;i++) if ($i=="src") {print $(i+1); exit}}')
  fi
  if [ -z "$ip" ] && command -v hostname >/dev/null; then
    ip=$(hostname -I 2>/dev/null | awk '{print $1}')
  fi
  printf '%s' "$ip"
}

prompt() { # var prompt default
  local _var=$1 _p=$2 _d=${3:-} _ans=""
  if [ -r /dev/tty ]; then
    if [ -n "$_d" ]; then printf '%s [%s]: ' "$_p" "$_d" > /dev/tty
    else printf '%s: ' "$_p" > /dev/tty; fi
    IFS= read -r _ans < /dev/tty || true
  fi
  [ -n "$_ans" ] || _ans=$_d
  printf -v "$_var" '%s' "$_ans"
}

menu() { # var prompt options...  (numbered; stores selected value in var)
  local _var=$1 _p=$2; shift 2
  local -a _opts=("$@")
  local _i=1 _ans="" _n=${#_opts[@]}
  printf '%s\n' "$_p" > /dev/tty
  for opt in "${_opts[@]}"; do
    printf '  %d) %s\n' "$_i" "$opt" > /dev/tty
    _i=$((_i + 1))
  done
  printf 'Choice [1]: ' > /dev/tty
  IFS= read -r _ans < /dev/tty || true
  [ -n "$_ans" ] || _ans=1
  case "$_ans" in
    *[!0-9]*|"") die "invalid menu choice" ;;
  esac
  if [ "$_ans" -lt 1 ] || [ "$_ans" -gt "$_n" ]; then
    die "invalid menu choice"
  fi
  printf -v "$_var" '%s' "${_opts[_ans-1]}"
}

# validate_listen accepts host:port, [ipv6]:port, or :port. Rejects bare "2083".
validate_listen() {
  local a=$1
  printf '%s' "$a" | grep -Eq '^(\[[0-9a-fA-F:]+\]|[^:[:space:]]*)?:[0-9]{1,5}$' \
    || die "listen must be host:port or :port (got $a); e.g. $(detect_any_ipv4):443 or :443 — not bare 2083"
  local port=${a##*:}
  if ! [ "$port" -ge 1 ] 2>/dev/null || ! [ "$port" -le 65535 ] 2>/dev/null; then
    die "listen port out of range: $port"
  fi
}

listen_includes_loopback() {
  local a=${1:-:443} host
  case "$a" in
    :*|0.0.0.0:*|"[::]":*|"[::0]":*) return 0 ;;
  esac
  host=${a%:*}
  host=${host#[}; host=${host%]}
  case "$host" in
    ""|127.*|localhost|::1|0.0.0.0|::) return 0 ;;
  esac
  return 1
}

decoy_host_port() {
  DECOY_HOST=${DECOY%:*}
  DECOY_PORT=${DECOY##*:}
  DECOY_HOST=${DECOY_HOST#[}; DECOY_HOST=${DECOY_HOST%]}
}

check_listen_decoy_collision() {
  decoy_host_port
  case "$DECOY_HOST" in 127.*|localhost|::1)
    if [ "$DECOY_PORT" = "$(listen_port)" ] && listen_includes_loopback "${LISTEN:-:443}"; then
      die "listen ${LISTEN:-:443} includes loopback, so decoy $DECOY collides: pass --listen PUBLIC_IP:$(listen_port) or move the web server to another port"
    fi
    ;;
  esac
}

resolve_host_ips() {
  local host=$1
  if command -v getent >/dev/null; then
    getent ahostsv4 "$host" 2>/dev/null | awk '{print $1}' | sort -u
    return 0
  fi
  if command -v dig >/dev/null; then
    dig +short A "$host" 2>/dev/null | sort -u
    return 0
  fi
  printf ''
}

# Cloudflare / common CDN edge ranges used to refuse proxied DNS in front of a relay.
is_cdn_ip() {
  local ip=$1
  case "$ip" in
    104.16.*|104.17.*|104.18.*|104.19.*|104.20.*|104.21.*|104.22.*|104.23.*|104.24.*|104.25.*|104.26.*|104.27.*|104.28.*) return 0 ;;
    172.64.*|172.65.*|172.66.*|172.67.*|173.245.*|188.114.*|190.93.*|197.234.*|198.41.*) return 0 ;;
  esac
  return 1
}

this_host_ips() {
  local out="" ip
  ip=$(detect_public_ip)
  [ -n "$ip" ] && out="$ip"
  ip=$(detect_any_ipv4)
  if [ -n "$ip" ] && [[ " $out " != *" $ip "* ]]; then
    out="${out:+$out }$ip"
  fi
  if command -v hostname >/dev/null; then
    for ip in $(hostname -I 2>/dev/null); do
      [[ " $out " == *" $ip "* ]] && continue
      out="${out:+$out }$ip"
    done
  fi
  printf '%s' "$out"
}

check_domain_dns() {
  local host=$1 ips ip match=0 any=0 pub locals
  [ -n "$host" ] || return 0
  printf '%s' "$host" | grep -Eq '^[A-Za-z0-9.-]+$' || die "domain looks invalid: $host"
  locals=$(this_host_ips)
  pub=$(detect_public_ip)
  [ -n "$pub" ] || pub=$(detect_any_ipv4)
  ips=$(resolve_host_ips "$host")
  if [ -z "$ips" ]; then
    if [ "$REQUIRE_DNS" -eq 1 ] || [ "$NONINTERACTIVE" -eq 0 ]; then
      die "domain $host does not resolve; create a DNS-only A/AAAA to this host (${pub:-unknown IP}), not a proxied/orange-cloud record"
    fi
    warn "domain $host does not resolve yet; clients need a DNS-only A/AAAA to this host (${pub:-unknown}) (use --require-dns to fail hard)"
    return 0
  fi
  while IFS= read -r ip; do
    [ -n "$ip" ] || continue
    any=1
    if is_cdn_ip "$ip"; then
      die "domain $host → CDN edge $ip (proxied/orange-cloud). Relay knock needs DNS-only (grey-cloud) A/AAAA to THIS host (${pub:-unknown}). Cloudflare: DNS → record → Proxy status = DNS only"
    fi
  done <<< "$ips"
  if [ -n "$locals" ]; then
    while IFS= read -r ip; do
      [ -n "$ip" ] || continue
      for local_ip in $locals; do
        [ "$ip" = "$local_ip" ] && match=1
      done
    done <<< "$ips"
    if [ "$match" -eq 0 ]; then
      if [ "$REQUIRE_DNS" -eq 1 ] || [ "$NONINTERACTIVE" -eq 0 ]; then
        die "domain $host → [$(printf '%s' "$ips" | tr '\n' ' ')] but this host is ${pub:-$locals}. Set a DNS-only A/AAAA to ${pub:-that IP} (not CDN)"
      fi
      warn "domain $host → [$(printf '%s' "$ips" | tr '\n' ' ')], this host is ${pub:-$locals} (continuing; pass --require-dns to fail)"
    else
      log "domain $host resolves to this host (${pub:-$locals})"
    fi
  elif [ "$any" -eq 1 ]; then
    warn "could not detect this host's IP to compare with $host → $ips"
  fi
  check_domain_tls "$host"
}

# Live TLS handshake with SNI against this host's listen address (or first resolved IP).
check_domain_tls() {
  local host=$1 port target tip
  [ -n "$host" ] || return 0
  command -v openssl >/dev/null || { warn "openssl missing; skip live TLS check for $host"; return 0; }
  port=$(listen_port)
  tip=$(resolve_host_ips "$host" | head -n1)
  if [ -n "$tip" ]; then
    target="${tip}:${port}"
  else
    target="${host}:${port}"
  fi
  if openssl s_client -connect "$target" -servername "$host" -brief </dev/null 2>&1 | grep -qiE 'Protocol version|CONNECTION ESTABLISHED|Verification'; then
    log "TLS SNI $host ok on $target"
    return 0
  fi
  # Older openssl without -brief: accept a certificate dump as handshake success.
  if openssl s_client -connect "$target" -servername "$host" </dev/null 2>/dev/null | grep -q 'BEGIN CERTIFICATE'; then
    log "TLS SNI $host ok on $target"
    return 0
  fi
  if [ "$REQUIRE_DNS" -eq 1 ] || [ "$NONINTERACTIVE" -eq 0 ]; then
    die "TLS handshake with SNI=$host to $target failed; decoy/relay must answer on :$port for that domain"
  fi
  warn "TLS handshake with SNI=$host to $target failed (continuing; pass --require-dns to fail hard)"
}

# Strip whitespace/newlines so a hard-wrapped TUI token still works when pasted.
normalize_enroll_token() {
  ENROLL_TOKEN=$(printf '%s' "${ENROLL_TOKEN:-}" | tr -d '[:space:]')
}

# Loads addr/domain/dns_carrier from a curated enroll token without consuming it.
# Fills empty LISTEN/DOMAIN/DNS_CARRIER so the installer does not re-ask core answers.
apply_enroll_pending() {
  [ "$REGISTER" -eq 0 ] || return 0
  normalize_enroll_token
  [ -n "${ENROLL_TOKEN:-}" ] || return 0
  command -v curl >/dev/null || die "curl is required to load pending relay metadata from the enroll token"
  command -v python3 >/dev/null || die "python3 is required to parse pending relay metadata from control"
  local url="${CONTROL%/}/v1/relays/enroll/pending" tmp http json parsed p_addr p_domain p_dns name hint=""
  local curl_pin=()
  if [ -n "$PIN" ]; then
    curl_pin=(--pinnedpubkey "sha256//${PIN}")
  fi
  tmp=$(mktemp)
  http=$(curl -sS -o "$tmp" -w '%{http_code}' --max-time 20 \
    "${curl_pin[@]}" \
    -H "Authorization: Bearer ${ENROLL_TOKEN}" -H "Accept: application/json" "$url" 2>/dev/null || printf '000')
  if [ "$http" != "200" ]; then
    if [ "$http" = "401" ]; then
      hint=" Token invalid, expired, truncated on copy, or already used — on core: Relays → Show enroll token (or: dvadmin relays enroll-token ID)."
    elif [ "$http" = "404" ] || [ "$http" = "000" ] || grep -qi '<html' "$tmp" 2>/dev/null; then
      hint=" Wrong control domain (API is https://DOMAIN/api; default ctrl.dotvpn.org)."
    fi
    rm -f "$tmp"
    die "could not load pending relay from $url (HTTP ${http}).${hint}"
  fi
  json=$(cat "$tmp")
  rm -f "$tmp"
  parsed=$(printf '%s' "$json" | python3 -c 'import json,sys
d=json.load(sys.stdin)
print(d.get("addr") or "")
print(d.get("domain") or "")
print("1" if d.get("dns_carrier") else "")
print(d.get("name") or "")')
  {
    IFS= read -r p_addr
    IFS= read -r p_domain
    IFS= read -r p_dns || true
    IFS= read -r name || true
  } <<< "$parsed"
  if [ -z "$p_addr" ] || [ -z "$p_domain" ]; then
    die "pending relay response missing addr/domain from $url"
  fi
  if [ "$LISTEN_SET" -eq 0 ] || [ -z "$LISTEN" ]; then
    LISTEN=$p_addr
    LISTEN_SET=1
  fi
  if [ -z "$DOMAIN" ]; then
    DOMAIN=$p_domain
  fi
  if [ "$DNS_CARRIER_SET" -eq 0 ] && [ -n "$p_dns" ]; then
    DNS_CARRIER=1
    DNS_CARRIER_SET=1
  fi
  log "from enroll token: name=${name:--} listen=$LISTEN domain=$DOMAIN dns_carrier=$([ "$DNS_CARRIER" -eq 1 ] && echo on || echo off)"
}

check_control_reachable() {
  local url="${CONTROL%/}/healthz" code body
  local curl_pin=()
  if [ -n "$PIN" ]; then
    curl_pin=(--pinnedpubkey "sha256//${PIN}")
  fi
  body=$(mktemp)
  code=$(curl -sS -o "$body" -w '%{http_code}' --max-time 15 \
    "${curl_pin[@]}" "$url" 2>/dev/null || printf '000')
  if [ "$code" != "200" ] || ! grep -qi '^ok' "$body"; then
    rm -f "$body"
    die "control not reachable at $url (HTTP ${code}). Check DNS/TLS for ${CONTROL_DOMAIN} and that core mount is /api"
  fi
  rm -f "$body"
  log "control ok at $CONTROL"
}

udp53_lines() {
  ss -ulnp 2>/dev/null | awk '/:53([[:space:]]|$)/ {print}' || true
}

udp53_has_any() {
  [ -n "$(udp53_lines)" ]
}

# Non-stub: anything on :53 that is not systemd-resolved's 127.0.0.53/54 listener.
udp53_has_nonstub() {
  udp53_lines | grep -vE '127\.0\.0\.(53|54)' | grep -q .
}

fix_systemd_resolved_stub() {
  mkdir -p /etc/systemd/resolved.conf.d
  cat >/etc/systemd/resolved.conf.d/99-dotvpn-dns-carrier.conf <<'EOF'
[Resolve]
DNSStubListener=no
EOF
  # Keep local name resolution via upstream resolv.conf (not the stub).
  if [ -f /run/systemd/resolve/resolv.conf ]; then
    ln -sf /run/systemd/resolve/resolv.conf /etc/resolv.conf
  fi
  systemctl restart systemd-resolved
  sleep 1
  if udp53_lines | grep -qE '127\.0\.0\.(53|54)'; then
    die "systemd-resolved still holds UDP/53 after DNSStubListener=no"
  fi
  if udp53_has_nonstub; then
    die "UDP/53 still in use after disabling the resolved stub"
  fi
  log "disabled systemd-resolved DNS stub listener (UDP/53 free for carrier)"
}

check_dns_carrier() {
  [ "$DNS_CARRIER" -eq 1 ] || return 0
  [ -n "$DOMAIN" ] || die "--dns-carrier needs --domain"
  if [ "$SKIP_DNS_CARRIER" -eq 1 ]; then
    log "skipping DNS carrier (--skip-dns-carrier)"
    DNS_CARRIER=0
    return 0
  fi
  if ! udp53_has_any; then
    log "DNS carrier on (zone=$DOMAIN, UDP/53 free — protocol tunnel, not authoritative DNS)"
    return 0
  fi
  if udp53_has_nonstub; then
    die "UDP/53 is in use by a non-stub listener; free it, pass --skip-dns-carrier, or omit --dns-carrier"
  fi
  # Only the systemd-resolved stub is listening.
  if [ "$FIX_RESOLVED" -eq 1 ]; then
    fix_systemd_resolved_stub
    log "DNS carrier on (zone=$DOMAIN, UDP/53 free after resolved fix)"
    return 0
  fi
  if [ "$NONINTERACTIVE" -eq 1 ]; then
    die "UDP/53 held by systemd-resolved stub: pass --fix-resolved, --skip-dns-carrier, or omit --dns-carrier"
  fi
  local choice=""
  menu choice "UDP/53 is held by systemd-resolved (stub on 127.0.0.53). DNS carrier needs :53." \
    "fix resolved (disable DNSStubListener, free :53)" \
    "skip DNS carrier for this install" \
    "abort"
  case "$choice" in
    fix*) fix_systemd_resolved_stub ;;
    skip*) DNS_CARRIER=0; log "DNS carrier skipped" ;;
    *) die "aborted" ;;
  esac
  [ "$DNS_CARRIER" -eq 0 ] || log "DNS carrier on (zone=$DOMAIN, UDP/53 free — protocol tunnel, not authoritative DNS)"
}

ensure_host_packages() {
  local miss=()
  command -v curl >/dev/null || miss+=(curl)
  command -v ss >/dev/null || miss+=(iproute2)
  command -v sha256sum >/dev/null || miss+=(coreutils)
  case "$MODE" in auto|l4|hybrid) command -v nft >/dev/null || miss+=(nftables) ;; esac
  [ "${#miss[@]}" -eq 0 ] && return 0
  if command -v apt-get >/dev/null; then
    log "installing packages: ${miss[*]}"
    DEBIAN_FRONTEND=noninteractive apt-get update -qq
    DEBIAN_FRONTEND=noninteractive apt-get install -y -qq "${miss[@]}"
  elif command -v dnf >/dev/null; then
    log "installing packages: ${miss[*]}"
    dnf install -y -q "${miss[@]}"
  else
    die "missing packages (${miss[*]}); install them and re-run"
  fi
}

create_swapfile() {
  local sz=1G
  [ -e /swapfile ] && die "/swapfile already exists"
  log "creating ${sz} swap at /swapfile"
  if command -v fallocate >/dev/null; then
    fallocate -l "$sz" /swapfile || dd if=/dev/zero of=/swapfile bs=1M count=1024 status=none
  else
    dd if=/dev/zero of=/swapfile bs=1M count=1024 status=none
  fi
  chmod 600 /swapfile
  mkswap /swapfile >/dev/null
  swapon /swapfile
  if ! grep -qE '^/swapfile[[:space:]]' /etc/fstab 2>/dev/null; then
    printf '/swapfile none swap sw 0 0\n' >>/etc/fstab
  fi
  log "swap enabled"
}

maybe_setup_swap() {
  local swap_total choice=""
  swap_total=$(awk '/SwapTotal:/ {print $2}' /proc/meminfo 2>/dev/null || echo 0)
  [ "${swap_total:-0}" -gt 0 ] && return 0
  if [ "$CREATE_SWAP" -eq 1 ]; then
    create_swapfile
    return 0
  fi
  if [ "$NO_SWAP" -eq 1 ] || [ "$NONINTERACTIVE" -eq 1 ]; then
    warn "no swap configured (pass --create-swap to add 1GiB /swapfile)"
    return 0
  fi
  menu choice "No swap configured" "create 1GiB /swapfile" "continue without swap"
  case "$choice" in
    create*) create_swapfile ;;
    *) warn "continuing without swap" ;;
  esac
}

check_listen_tcp_free() {
  [ "$MODE" != l4 ] || return 0 # l4 has no userspace listener
  local port a=${LISTEN:-:443}
  port=${a##*:}
  port=${port:-443}
  # Occupied if something listens on *:port outside loopback.
  if ss -tlnp 2>/dev/null | grep -E "[:.]${port}[[:space:]]" | grep -vE '127\.0\.0\.1|\[::1\]' | grep -q .; then
    die "TCP :$port is already in use; free it or pass --listen HOST:OTHER_PORT"
  fi
}

maybe_setup_firewall() {
  [ "$FIREWALL" -eq 1 ] || return 0
  if command -v ufw >/dev/null && ufw status 2>/dev/null | grep -q "Status: active"; then
    return 0
  fi
  if command -v firewall-cmd >/dev/null && firewall-cmd --state >/dev/null 2>&1; then
    return 0
  fi
  if [ "$SETUP_FIREWALL" -eq 1 ]; then
    if command -v ufw >/dev/null; then
      log "enabling ufw"
      ufw --force enable >/dev/null
      return 0
    fi
    die "--setup-firewall needs ufw installed"
  fi
  if [ "$NONINTERACTIVE" -eq 1 ]; then
    warn "no active ufw/firewalld: host/provider firewall must allow the relay ports"
    return 0
  fi
  if ! command -v ufw >/dev/null; then
    warn "ufw not installed; ensure the provider firewall allows the relay ports"
    return 0
  fi
  local choice=""
  menu choice "No host firewall is active" "enable ufw and open relay ports" "skip (I manage the firewall)"
  case "$choice" in
    enable*) ufw --force enable >/dev/null; log "ufw enabled" ;;
    *) warn "skipping firewall setup" ;;
  esac
}

maybe_setup_fail2ban() {
  if systemctl is-active --quiet fail2ban 2>/dev/null; then
    log "fail2ban already active (SSH jail only; do not jail 443)"
    return 0
  fi
  if [ "$SETUP_FAIL2BAN" -eq 0 ] && [ "$NONINTERACTIVE" -eq 1 ]; then
    return 0
  fi
  if [ "$SETUP_FAIL2BAN" -eq 0 ]; then
    local choice=""
    menu choice "fail2ban (SSH brute-force only — never jail 443)" "install and enable" "skip"
    case "$choice" in
      install*) ;;
      *) return 0 ;;
    esac
  fi
  if command -v apt-get >/dev/null; then
    DEBIAN_FRONTEND=noninteractive apt-get update -qq
    DEBIAN_FRONTEND=noninteractive apt-get install -y -qq fail2ban
  elif command -v dnf >/dev/null; then
    dnf install -y -q fail2ban
  else
    warn "cannot install fail2ban automatically on this distro"
    return 0
  fi
  mkdir -p /etc/fail2ban/jail.d
  cat >/etc/fail2ban/jail.d/sshd.local <<'EOF'
[sshd]
enabled = true
EOF
  systemctl enable --now fail2ban
  log "fail2ban enabled (sshd jail only)"
}

preflight_host() {
  # Disk, clock, sysctl and port health are the binary's `doctor`, run after install.
  ensure_host_packages
  maybe_setup_swap
  check_listen_tcp_free
  maybe_setup_firewall
  maybe_setup_fail2ban
}

scan_web_stack() {
  local hits=""
  if systemctl is-active --quiet caddy 2>/dev/null || command -v caddy >/dev/null; then
    hits="${hits}caddy "
  fi
  if systemctl is-active --quiet nginx 2>/dev/null || command -v nginx >/dev/null; then
    hits="${hits}nginx "
  fi
  if ss -tln 2>/dev/null | grep -Eq '(:|\.)443\s'; then
    hits="${hits}listener:443 "
  fi
  printf '%s' "$hits"
}

validate_decoy_tls() {
  local host port
  decoy_host_port
  host=$DECOY_HOST; port=$DECOY_PORT
  (exec 3<>"/dev/tcp/$host/$port") 2>/dev/null || die "nothing answers on $DECOY: start the web server or use guided decoy setup"
  if command -v openssl >/dev/null; then
    openssl s_client -connect "$host:$port" -servername "${DOMAIN:-localhost}" </dev/null 2>/dev/null | grep -q 'BEGIN CERTIFICATE' \
      || die "decoy $DECOY did not complete a TLS handshake"
  fi
}

pkg_install() {
  local pkg=$1
  if command -v apt-get >/dev/null; then
    DEBIAN_FRONTEND=noninteractive apt-get update -qq
    DEBIAN_FRONTEND=noninteractive apt-get install -y -qq "$pkg"
  elif command -v dnf >/dev/null; then
    dnf install -y "$pkg"
  elif command -v yum >/dev/null; then
    yum install -y "$pkg"
  else
    die "no apt/dnf/yum to install $pkg; install a TLS web server yourself and pass --decoy"
  fi
}

setup_decoy_caddy() {
  local domain=$1 root=$2
  command -v caddy >/dev/null || pkg_install caddy
  command -v caddy >/dev/null || die "caddy install failed"
  install -d -m 0755 "$root"
  if [ ! -f "$root/index.html" ]; then
    cat >"$root/index.html" <<EOF
<!doctype html><html lang="en"><head><meta charset="utf-8"><title>$domain</title></head>
<body><h1>$domain</h1><p>Operator site.</p></body></html>
EOF
  fi
  cat >/etc/caddy/Caddyfile <<EOF
{
  auto_https disable_redirects
  http_port 8080
  https_port 8443
}
$domain:8443 {
  bind 127.0.0.1
  root * $root
  file_server
  header -Alt-Svc
}
EOF
  systemctl enable --now caddy
  sleep 1
  DECOY="127.0.0.1:8443"
  log "guided Caddy decoy on $DECOY for $domain (site root $root)"
}

setup_decoy_nginx() {
  local domain=$1 root=$2
  command -v nginx >/dev/null || pkg_install nginx
  command -v nginx >/dev/null || die "nginx install failed"
  install -d -m 0755 "$root" /etc/nginx/ssl
  if [ ! -f "$root/index.html" ]; then
    cat >"$root/index.html" <<EOF
<!doctype html><html lang="en"><head><meta charset="utf-8"><title>$domain</title></head>
<body><h1>$domain</h1><p>Operator site.</p></body></html>
EOF
  fi
  if [ ! -f /etc/nginx/ssl/decoy.crt ]; then
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
      -keyout /etc/nginx/ssl/decoy.key -out /etc/nginx/ssl/decoy.crt \
      -subj "/CN=$domain" -addext "subjectAltName=DNS:$domain" -days 825 2>/dev/null \
      || openssl req -x509 -newkey rsa:2048 -nodes \
      -keyout /etc/nginx/ssl/decoy.key -out /etc/nginx/ssl/decoy.crt \
      -subj "/CN=$domain" -days 825
  fi
  cat >/etc/nginx/sites-available/dotvpn-decoy <<EOF
server {
  listen 127.0.0.1:8443 ssl;
  server_name $domain;
  ssl_certificate /etc/nginx/ssl/decoy.crt;
  ssl_certificate_key /etc/nginx/ssl/decoy.key;
  root $root;
  index index.html;
  add_header Alt-Svc "" always;
}
EOF
  ln -sfn /etc/nginx/sites-available/dotvpn-decoy /etc/nginx/sites-enabled/dotvpn-decoy 2>/dev/null || true
  nginx -t
  systemctl enable --now nginx
  systemctl reload nginx 2>/dev/null || systemctl restart nginx
  DECOY="127.0.0.1:8443"
  log "guided nginx decoy on $DECOY for $domain (site root $root; self-signed until you add a real cert)"
}

run_guided_decoy() {
  local domain=$1 choice="caddy" root
  [ -n "$domain" ] || die "guided decoy needs a domain (--domain)"
  root="${DECOY_SITE_ROOT:-/var/www/$domain}"
  if [ "$NONINTERACTIVE" -eq 0 ]; then
    prompt root "Site root directory for decoy content" "$root"
    if command -v caddy >/dev/null || command -v apt-get >/dev/null; then
      menu choice "Decoy web server" "caddy (recommended)" "nginx"
      case "$choice" in nginx*) choice=nginx ;; *) choice=caddy ;; esac
    else
      choice=nginx
    fi
  else
    if command -v caddy >/dev/null; then choice=caddy
    elif command -v nginx >/dev/null; then choice=nginx
    else choice=caddy
    fi
  fi
  DECOY_SITE_ROOT=$root
  case "$choice" in
    nginx) setup_decoy_nginx "$domain" "$root" ;;
    *) setup_decoy_caddy "$domain" "$root" ;;
  esac
}

show_host_ip_hint() {
  local ips
  ips=$(this_host_ips)
  if [ -n "$ips" ]; then
    printf '%s\n' "This host IP(s): $ips" > /dev/tty
    printf '%s\n' "Point a DNS-only (grey-cloud) A/AAAA at that IP. Proxied/orange-cloud CDN will fail." > /dev/tty
  else
    printf '%s\n' "Could not detect this host's public IP; you will need it for DNS." > /dev/tty
  fi
}

interactive_fill() {
  [ "$ACTION" = install ] || return 0
  [ "$NONINTERACTIVE" -eq 0 ] || return 0
  local mode_choice="" cand="" decoy_choice="" adv_choice="" listen_choice="" stack="" curated_from_token=0 donation_choice=""
  echo > /dev/tty
  printf '%s\n' "Dot VPN relay installer" > /dev/tty
  printf '%s\n' "Curated: create the relay in core first, then paste only the one-time token here." > /dev/tty
  printf '%s\n' "Community: self-register (no token); you set domain/listen on this host." > /dev/tty
  echo > /dev/tty
  if [ "$REGISTER_SET" -eq 0 ]; then
    menu mode_choice "Mode" "enroll (curated token)" "register (community)" "abort"
    case "$mode_choice" in
      register*) REGISTER=1 ;;
      abort*) die "aborted" ;;
      *) REGISTER=0 ;;
    esac
  fi
  # Control domain only; API path is always /api on that host.
  if [ "$CONTROL_SET" -eq 0 ]; then
    printf '%s\n' "Control domain (API at https://DOMAIN/api). Default is production." > /dev/tty
    prompt CONTROL_DOMAIN "Control domain" "$CONTROL_DOMAIN"
    set_control_domain "$CONTROL_DOMAIN"
    CONTROL_SET=1
  fi
  check_control_reachable
  if [ "$REGISTER" -eq 0 ] && [ "$INIT_ONLY" -eq 0 ]; then
    if [ -z "${ENROLL_TOKEN:-}" ]; then
      printf '%s\n' "On core: Relays → Add (name, public IP, port, domain). Then paste the token below." > /dev/tty
      IFS= read -rsp "enrollment token: " ENROLL_TOKEN < /dev/tty || true
      echo > /dev/tty
    fi
    normalize_enroll_token
    [ -n "${ENROLL_TOKEN:-}" ] || die "no enrollment token: create a relay in core TUI/CLI first, or pass ENROLL_TOKEN / --init-only"
    apply_enroll_pending
    curated_from_token=1
  fi
  if [ "$curated_from_token" -eq 0 ]; then
    show_host_ip_hint
    echo > /dev/tty
    if [ -z "$DOMAIN" ]; then
      prompt DOMAIN "Domain (DNS-only A/AAAA to this host; TLS SNI + DNS zone)" ""
      [ -n "$DOMAIN" ] || die "domain is required"
    fi
    if [ "$LISTEN_SET" -eq 0 ]; then
      cand=$(detect_public_ip)
      [ -n "$cand" ] || cand=$(detect_any_ipv4)
      if [ -n "$cand" ]; then
        menu listen_choice "Public listen address" "${cand}:443" "custom"
        if [[ "$listen_choice" == custom ]]; then
          prompt LISTEN "Listen host:port" "${cand}:443"
        else
          LISTEN=$listen_choice
        fi
      else
        prompt LISTEN "Public listen address (host:port or :port)" ":443"
      fi
      LISTEN_SET=1
    fi
  else
    printf '%s\n' "Using listen/domain/dns already set on core for this token." > /dev/tty
  fi
  validate_listen "${LISTEN:-:443}"
  stack=$(scan_web_stack)
  if [ -z "$DECOY" ] && [ "$SETUP_DECOY" -eq 0 ]; then
    [ -n "$stack" ] && printf 'Detected web stack: %s\n' "$stack" > /dev/tty
    menu decoy_choice "Decoy TLS site (probe resistance)" \
      "use / set up existing HOST:PORT" \
      "I already configured a site (enter HOST:PORT)" \
      "guided setup now (system Caddy/nginx on loopback)"
    case "$decoy_choice" in
      guided*) SETUP_DECOY=1 ;;
      *"already"*) prompt DECOY "Decoy HOST:PORT" "127.0.0.1:8443" ;;
      *) prompt DECOY "Decoy HOST:PORT" "127.0.0.1:8443" ;;
    esac
  fi
  # DNS carrier is advanced; curated tokens already carry dns_carrier when set on core.
  if [ "$DNS_CARRIER_SET" -eq 0 ] && [ "$curated_from_token" -eq 0 ]; then
    menu adv_choice "Advanced options" "none (recommended)" "DNS carrier (UDP/53, same domain)"
    if [[ "$adv_choice" == DNS* ]]; then
      DNS_CARRIER=1
      DNS_CARRIER_SET=1
      : # domain already set
    fi
  fi
  if [ "$REGISTER" -eq 1 ]; then
    menu donation_choice "Relay visibility" \
      "private (invite link only)" \
      "donate capacity to the public network"
    case "$donation_choice" in
      donate*) DONATE=1 ;;
      *) DONATE=0 ;;
    esac
    prompt EMAIL "Notification email (optional)" "$EMAIL"
  fi
  if [ "$BEAT_MODE_SET" -eq 0 ]; then
    printf '%s\n' "Beat mode is independent of the control domain." > /dev/tty
    printf '%s\n' "Only 'normal' (~45–75s) keeps community / requires_beat relays in pools." > /dev/tty
    if [ "$REGISTER" -eq 1 ]; then
      menu BEAT_MODE "Beat mode" \
        "normal (recommended for community pool membership)" \
        "disabled" \
        "conservative (1h telemetry; not pool-live)" \
        "telemetry (12h; not pool-live)"
    else
      menu BEAT_MODE "Beat mode" \
        "disabled (default; seizure-friendly)" \
        "normal (~45–75s; set requires_beat on control for pools)" \
        "conservative (1h telemetry)" \
        "telemetry (12h)"
    fi
    case "$BEAT_MODE" in
      normal*) BEAT_MODE=normal ;;
      conservative*) BEAT_MODE=conservative ;;
      telemetry*) BEAT_MODE=telemetry ;;
      *) BEAT_MODE=disabled ;;
    esac
    BEAT_MODE_SET=1
  fi
  if [ "$REGISTER" -eq 0 ] && [ "$BEAT_MODE" != "disabled" ] && [ "$CONTROL_DOMAIN" != "ctrl.dotvpn.org" ]; then
    local sc=y
    prompt sc "Persist control URL override for beats? (needed for non-default control)" "y"
    case "$sc" in y|Y|yes|YES) STORE_CONTROL=1 ;; esac
  fi
  local bw_ask=n
  prompt bw_ask "Set app-level bandwidth caps? (ingress/egress Mbps)" "n"
  case "$bw_ask" in
    y|Y|yes|YES)
      prompt BW_INGRESS "Ingress Mbps (peer→relay; 0=unlimited)" "${BW_INGRESS:-0}"
      prompt BW_EGRESS "Egress Mbps (relay→peer; 0=unlimited)" "${BW_EGRESS:-0}"
      local avg_ask=n
      prompt avg_ask "Enable 24h average soft-cap (DC throttle pattern)?" "n"
      case "$avg_ask" in
        y|Y|yes|YES)
          prompt BW_AVG_CAP "24h average cap Mbps" "${BW_AVG_CAP:-100}"
          prompt BW_THROTTLE "Throttle to Mbps when over average" "${BW_THROTTLE:-100}"
          ;;
      esac
      ;;
  esac
  local gate_ask=n
  prompt gate_ask "Cap how many sessions this relay takes before telling clients it is full?" "n"
  case "$gate_ask" in
    y|Y|yes|YES)
      prompt MAX_STREAMS "Max live sessions (0=no manual cap)" "${MAX_STREAMS:-0}"
      prompt MAX_MBPS "Max total Mbps (0=no manual cap)" "${MAX_MBPS:-0}"
      ;;
  esac
  echo
  log "summary: mode=$([ "$REGISTER" -eq 1 ] && echo register || echo enroll) visibility=$([ "$DONATE" -eq 1 ] && echo donated || echo private) email=${EMAIL:--} decoy=${DECOY:-guided} listen=${LISTEN:-:443} domain=${DOMAIN:--} dns_carrier=$([ "$DNS_CARRIER" -eq 1 ] && echo on || echo off) control=$CONTROL beat=$BEAT_MODE bw_in=${BW_INGRESS:--} bw_out=${BW_EGRESS:--}"
  local ok=y
  prompt ok "Proceed?" "y"
  case "$ok" in y|Y|yes|YES) ;; *) die "aborted" ;; esac
}

interactive_fill
# Non-interactive: validate control, then pull listen/domain/dns from the token.
if [ "$ACTION" = install ] && [ "$NONINTERACTIVE" -eq 1 ]; then
  check_control_reachable
  if [ "$REGISTER" -eq 0 ] && [ -n "${ENROLL_TOKEN:-}" ]; then
    apply_enroll_pending
  fi
fi

# Words for a random lowkey name. None may contain a forbidden token.
WORDS=(amber birch cedar dune ember fjord grove harbor iris juniper kelp lumen maple nectar olive pebble quartz reed slate tundra)
FORBIDDEN='dotvpn|payam|relay|vpn'

rand_u16() { od -An -N2 -tu2 /dev/urandom | tr -d ' \n'; }

if [ "$LOWKEY" -eq 1 ]; then
  if [ -z "$NAME" ]; then
    [ "$ACTION" = install ] || die "--name is required with --$ACTION"
    NAME="${WORDS[$(( $(rand_u16) % ${#WORDS[@]} ))]}-$(od -An -N2 -tx1 /dev/urandom | tr -d ' \n')"
    GENERATED_NAME=1
  fi
  printf '%s' "$NAME" | grep -Eq '^[a-z][a-z0-9-]{2,24}$' || die "--name must match [a-z][a-z0-9-]{2,24}"
  if printf '%s' "$NAME" | grep -Eqi "$FORBIDDEN"; then die "--name must not contain dotvpn, payam, relay or vpn"; fi
  ASSET_PREFIX=dotvpn-relay-neutral
else
  [ -z "$NAME" ] || die "--name needs --lowkey (a standard install uses the project names)"
  NAME=dotvpn-relay
  ASSET_PREFIX=dotvpn-relay
fi
GENERATED_NAME="${GENERATED_NAME:-0}"

BIN="/usr/local/bin/$NAME"
CONF_DIR="/etc/$NAME"
CONF="$CONF_DIR/config.yaml"
UNIT_FILE="/etc/systemd/system/$NAME.service"

arch() {
  case "$(uname -m)" in
    x86_64|amd64) echo amd64 ;;
    aarch64|arm64) echo arm64 ;;
    *) die "unsupported architecture $(uname -m)" ;;
  esac
}

fetch() { # url dest
  if command -v curl >/dev/null; then curl -fsSL --retry 3 -o "$2" "$1"
  elif command -v wget >/dev/null; then wget -q -O "$2" "$1"
  else die "curl or wget required"; fi
}

verify_checksums_cosign() { # dir with checksums.txt (+ optional .sigstore.json)
  local dir=$1 base want_cosign=0
  if command -v cosign >/dev/null; then want_cosign=1; fi
  [ "${REQUIRE_COSIGN:-0}" = 1 ] && want_cosign=1
  [ "$want_cosign" -eq 1 ] || return 0
  command -v cosign >/dev/null || die "REQUIRE_COSIGN=1 but cosign is not installed"
  if [ ! -f "$dir/checksums.txt.sigstore.json" ]; then
    if [ -n "$FROM_DIR" ]; then
      die "checksums.txt.sigstore.json missing in --from-dir (required when cosign is available or REQUIRE_COSIGN=1)"
    fi
    if [ "$VERSION" = latest ]; then base="https://github.com/$REPO/releases/latest/download"
    else base="https://github.com/$REPO/releases/download/$VERSION"; fi
    fetch "$base/checksums.txt.sigstore.json" "$dir/checksums.txt.sigstore.json"
  fi
  log "verifying checksums.txt with cosign"
  cosign verify-blob --bundle "$dir/checksums.txt.sigstore.json" \
    --certificate-identity-regexp "https://github.com/$REPO/" \
    --certificate-oidc-issuer https://token.actions.githubusercontent.com \
    "$dir/checksums.txt" >/dev/null
}

install_binary() {
  local tmp a name base want got
  tmp=$(mktemp -d); trap 'rm -rf "$tmp"' RETURN
  a=$(arch); name="${ASSET_PREFIX}_linux_$a"
  if [ -n "$FROM_DIR" ]; then
    cp "$FROM_DIR/$name" "$tmp/bin"
    [ -f "$FROM_DIR/checksums.txt" ] && cp "$FROM_DIR/checksums.txt" "$tmp/checksums.txt"
    [ -f "$FROM_DIR/checksums.txt.sigstore.json" ] && cp "$FROM_DIR/checksums.txt.sigstore.json" "$tmp/checksums.txt.sigstore.json"
  else
    if [ "$VERSION" = latest ]; then base="https://github.com/$REPO/releases/latest/download"
    else base="https://github.com/$REPO/releases/download/$VERSION"; fi
    log "downloading $name ($VERSION)"
    fetch "$base/$name" "$tmp/bin"
    fetch "$base/checksums.txt" "$tmp/checksums.txt"
  fi
  [ -f "$tmp/checksums.txt" ] || die "checksums.txt missing: refusing to install an unverified binary"
  verify_checksums_cosign "$tmp"
  want=$(awk -v n="$name" '$2==n {print $1}' "$tmp/checksums.txt")
  [ -n "$want" ] || die "no checksum for $name"
  got=$(sha256sum "$tmp/bin" | awk '{print $1}')
  [ "$want" = "$got" ] || die "checksum mismatch for $name"
  chmod 0755 "$tmp/bin"
  "$tmp/bin" version >/dev/null || die "binary does not run on this host"
  [ -f "$BIN" ] && cp -f "$BIN" "$BIN.prev"
  install -m 0755 "$tmp/bin" "$BIN.new"
  mv -f "$BIN.new" "$BIN"
  # Standard install only: short ops alias. Lowkey must not plant a project name.
  if [ "$LOWKEY" -eq 0 ] && [ "$NAME" = "dotvpn-relay" ]; then
    ln -sfn "$BIN" /usr/local/bin/dvrelay
  fi
}

ensure_user() {
  id "$NAME" >/dev/null 2>&1 && die "user $NAME already exists; choose another --name"
  useradd --system --user-group --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin "$NAME"
  install -d -o root -g "$NAME" -m 0750 "$CONF_DIR"
}

check_decoy() {
  [ "$MODE" != l4 ] || return 0 # l4 has no userspace listener and no decoy
  [ -n "$DECOY" ] || die "--decoy HOST:PORT is required: point it at your real TLS web server (ADR-016), or pass --setup-decoy"
  printf '%s' "$DECOY" | grep -Eq '^([^:[:space:]]+|\[[0-9a-fA-F:]+\]):[0-9]{1,5}$' || die "--decoy must be HOST:PORT"
  decoy_host_port
  case "$DECOY_HOST" in
    127.0.0.1|localhost|::1) ;;
    *) warn "decoy $DECOY_HOST is not loopback: probe traffic is replayed to it over the network" ;;
  esac
  check_listen_decoy_collision
  if [ "$SETUP_DECOY" -eq 1 ] || [ "$NONINTERACTIVE" -eq 0 ]; then
    validate_decoy_tls
  else
    (exec 3<>"/dev/tcp/$DECOY_HOST/$DECOY_PORT") 2>/dev/null \
      || warn "nothing answers on $DECOY yet: start the web server before the relay, or probes will not get a site"
  fi
}

pick_admin_port() {
  local p
  for _ in 1 2 3 4 5 6 7 8 9 10; do
    p=$(( $(rand_u16) % 30000 + 20000 ))
    ss -tln 2>/dev/null | grep -q ":$p " || { echo "$p"; return; }
  done
  die "no free admin port found"
}

write_unit() {
  local desc="dotvpn relay" extra="" run_flags="-config $CONF"
  local caps="CAP_NET_BIND_SERVICE" families="AF_INET AF_INET6 AF_UNIX"
  # l4/hybrid program nftables through netlink: the only extra privilege they get.
  case "$MODE" in l4|hybrid) caps="CAP_NET_BIND_SERVICE CAP_NET_ADMIN"; families="$families AF_NETLINK" ;; esac
  [ "$LOWKEY" -eq 1 ] && desc="$NAME"
  [ "$QUIET" -eq 1 ] && extra="LogLevelMax=warning"
  cat >"$UNIT_FILE" <<EOF
[Unit]
Description=$desc
After=network-online.target
Wants=network-online.target

[Service]
User=$NAME
Group=$NAME
ExecStart=$BIN run $run_flags
Restart=always
RestartSec=3
LimitNOFILE=1048576
AmbientCapabilities=$caps
CapabilityBoundingSet=$caps
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
PrivateDevices=true
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectKernelLogs=true
ProtectControlGroups=true
ProtectClock=true
ProtectHostname=true
RestrictAddressFamilies=$families
RestrictNamespaces=true
RestrictSUIDSGID=true
RemoveIPC=true
LockPersonality=true
MemoryDenyWriteExecute=true
SystemCallArchitectures=native
SystemCallFilter=@system-service
ReadOnlyPaths=$CONF_DIR
$extra

[Install]
WantedBy=multi-user.target
EOF
  chmod 0644 "$UNIT_FILE"
  systemctl daemon-reload
}

open_ports() {
  [ "$FIREWALL" -eq 1 ] || return 0
  local ports=() p
  case "$MODE" in
    l4)
      p=$(conf_port tcp_port); [ -z "$p" ] || ports+=("$p/tcp")
      p=$(conf_port udp_port); [ -z "$p" ] || ports+=("$p/udp") ;;
    hybrid)
      ports+=("$(listen_port)/tcp")
      p=$(conf_port udp_port); [ -z "$p" ] || ports+=("$p/udp") ;;
    *) ports+=("$(listen_port)/tcp") ;;
  esac
  [ "$DNS_CARRIER" -ne 1 ] || ports+=(53/udp)
  [ "${#ports[@]}" -gt 0 ] || return 0
  local fw=""
  if command -v ufw >/dev/null && ufw status 2>/dev/null | grep -q "Status: active"; then fw=ufw
  elif command -v firewall-cmd >/dev/null && firewall-cmd --state >/dev/null 2>&1; then fw=firewalld
  else
    warn "no active ufw/firewalld: ensure ${ports[*]} are reachable on the host/provider firewall"
    return 0
  fi
  for p in "${ports[@]}"; do
    if [ "$fw" = ufw ]; then ufw allow "$p" >/dev/null; else firewall-cmd -q --permanent --add-port="$p"; fi
  done
  [ "$fw" = ufw ] || firewall-cmd -q --reload
  # uninstall closes exactly these.
  printf '%s\n' "${ports[@]}" >"$CONF_DIR/firewall.ports"
  log "opened ${ports[*]} in $fw (uninstall closes them)"
}

do_init() {
  if [ -f "$CONF" ]; then log "keeping existing $CONF"; return; fi
  # l4 has no decoy: setup writes its config (and identity) itself.
  [ "$MODE" != l4 ] || return 0
  local args=(init -config "$CONF" -decoy "$DECOY")
  [ -n "$LISTEN" ] && args+=(-listen "$LISTEN")
  [ -n "$DOMAIN" ] && args+=(-domain "$DOMAIN")
  [ "$DNS_CARRIER" -eq 1 ] && args+=(-dns)
  [ "$LOWKEY" -eq 1 ] && args+=(-admin-listen "127.0.0.1:$(pick_admin_port)")
  "$BIN" "${args[@]}"
  fix_conf_owner
}

# do_setup lets the binary decide and record the mode, write the l4 section and
# apply host tuning. The mode checks live in the binary (`setup`, `doctor`), not here.
do_setup() {
  local args=(setup -config "$CONF" -yes -mode "${MODE:-l7}")
  [ -n "$INTENT" ] && args+=(-intent "$INTENT")
  [ -n "$TARGET" ] && args+=(-target "$TARGET")
  [ -n "$TCP_PORT" ] && args+=(-tcp-port "$TCP_PORT")
  [ -n "$UDP_PORT" ] && args+=(-udp-port "$UDP_PORT")
  [ "$MODE" = l4 ] && [ -n "$DECOY" ] && args+=(-decoy "$DECOY")
  [ "$MODE" = l4 ] && [ -n "$DOMAIN" ] && args+=(-domain "$DOMAIN")
  "$BIN" "${args[@]}"
  fix_conf_owner
  MODE=$(awk '/^mode:/ {print $2; exit}' "$CONF")
  MODE=${MODE:-l7}
}

# conf_port KEY reads a port from the config's l4 section ("" when unset).
conf_port() {
  awk -v k="$1:" '$1==k {print $2; exit}' "$CONF"
}

# enroll rewrites the config by atomic rename, so ownership must be restored after it.
fix_conf_owner() {
  chown root:"$NAME" "$CONF"
  chmod 0640 "$CONF"
}

read_token() {
  if [ -n "${ENROLL_TOKEN:-}" ]; then normalize_enroll_token; return; fi
  if [ "$TOKEN_STDIN" -eq 1 ]; then IFS= read -r ENROLL_TOKEN || true
  elif [ -r /dev/tty ]; then IFS= read -rsp "enrollment token: " ENROLL_TOKEN </dev/tty || true; echo >&2
  fi
  normalize_enroll_token
  [ -n "${ENROLL_TOKEN:-}" ] || die "no enrollment token: set ENROLL_TOKEN, use --token-stdin, or run from a terminal"
}

listen_port() {
  local a=${LISTEN:-:443}
  case "$a" in
    *:*) printf '%s' "${a##*:}" ;;
    *) printf '%s' 443 ;;
  esac
}

do_enroll() {
  ENROLLED=0
  if [ "$INIT_ONLY" -eq 1 ]; then
    log "init-only: skipping enroll/register"
    return 0
  fi
  if ! grep -q '^trusted_keys: \[\]' "$CONF"; then log "already enrolled"; ENROLLED=1; return; fi
  if [ "$REGISTER" -eq 1 ]; then
    [ -n "$DOMAIN" ] || die "--register needs --domain HOST"
    local args=(register -config "$CONF" -control "$CONTROL" -domain "$DOMAIN" -port "$(listen_port)")
    [ -n "$PIN" ] && args+=(-pin "$PIN")
    [ "$DNS_CARRIER" -eq 1 ] && args+=(-dns)
    # Community register stores control_url; beat_mode defaults to normal in the binary.
    "$BIN" "${args[@]}"
    fix_conf_owner
    if [ "$DONATE" -eq 1 ] || [ -n "$EMAIL" ]; then
      local profile_args=(profile -config "$CONF")
      [ "$DONATE" -eq 1 ] && profile_args+=(-public)
      [ -n "$EMAIL" ] && profile_args+=(-email "$EMAIL")
      "$BIN" "${profile_args[@]}"
    fi
    apply_ops_config
    ENROLLED=1
    return
  fi
  # Curated enroll requires a token unless --init-only.
  if [ -z "${ENROLL_TOKEN:-}" ] && [ "$TOKEN_STDIN" -eq 0 ] && [ ! -r /dev/tty ]; then
    die "not enrolled: set ENROLL_TOKEN for curated enroll, pass --register --domain HOST, or --init-only"
  fi
  read_token
  local args=(enroll -config "$CONF" -control "$CONTROL" -token -)
  [ -n "$PIN" ] && args+=(-pin "$PIN")
  [ -n "$LISTEN" ] && args+=(-addr "$LISTEN")
  [ -n "$DOMAIN" ] && args+=(-domain "$DOMAIN")
  [ -n "$BEAT_MODE" ] && args+=(-beat-mode "$BEAT_MODE")
  [ "$STORE_CONTROL" -eq 1 ] && args+=(-store-control)
  # The token goes through stdin, never argv. ponytail: the control URL is in argv
  # for the seconds enroll runs (visible to `ps`); override is stored only with -store-control.
  printf '%s\n' "$ENROLL_TOKEN" | "$BIN" "${args[@]}"
  unset ENROLL_TOKEN
  fix_conf_owner
  apply_ops_config
  ENROLLED=1
}

# apply_ops_config sets beat mode / bandwidth / sni after enroll or register.
apply_ops_config() {
  local mode="$BEAT_MODE" conf_args=(configure -config "$CONF")
  if [ -z "$mode" ]; then
    if [ "$REGISTER" -eq 1 ]; then mode=normal; else mode=disabled; fi
  fi
  case "$mode" in
    disabled|normal|conservative|telemetry) ;;
    *) die "invalid --beat-mode: $mode (want disabled|normal|conservative|telemetry)" ;;
  esac
  conf_args+=(-beat-mode "$mode")
  if [ "$REGISTER" -eq 1 ] && [ "$mode" != "normal" ] && [ "$mode" != "disabled" ]; then
    warn "beat_mode=$mode will not keep community relays in pools (core stale window is 90s)"
  fi
  if [ -n "$DOMAIN" ]; then conf_args+=(-domain "$DOMAIN"); fi
  if [ -n "$BW_INGRESS" ]; then conf_args+=(-bandwidth-ingress "$BW_INGRESS"); fi
  if [ -n "$BW_EGRESS" ]; then conf_args+=(-bandwidth-egress "$BW_EGRESS"); fi
  if [ -n "$MAX_STREAMS" ]; then conf_args+=(-max-streams "$MAX_STREAMS"); fi
  if [ -n "$MAX_MBPS" ]; then conf_args+=(-max-mbps "$MAX_MBPS"); fi
  if [ -n "$BW_AVG_CAP" ] || [ -n "$BW_THROTTLE" ]; then
    [ -n "$BW_AVG_CAP" ] && [ -n "$BW_THROTTLE" ] || die "--bw-avg-cap and --bw-throttle go together"
    conf_args+=(-avg-window 24h -avg-cap "$BW_AVG_CAP" -throttle "$BW_THROTTLE")
  fi
  "$BIN" "${conf_args[@]}"
  fix_conf_owner
}

# Self-audit (lowkey): no installer-created name, path, file, binary, process,
# unit text or log line may carry the project name.
audit() {
  local bad=0 pid f
  row() { printf '  %-5s %s\n' "$1" "$2"; [ "$1" = FAIL ] && bad=1; return 0; }
  echo; log "self-audit (forbidden tokens: dotvpn payam relay vpn)"
  for f in "$NAME" "$BIN" "$BIN.prev" "$CONF_DIR" "$CONF" "$UNIT_FILE"; do
    if printf '%s' "$f" | grep -Eqi "$FORBIDDEN"; then row FAIL "name: $f"; else row ok "name: $f"; fi
  done
  # Key material is random base64 and can spell a token by chance: skip those lines.
  if grep -vE '^[[:space:]]*(identity_key:|- )' "$CONF" | grep -Eqi "$FORBIDDEN"; then
    row FAIL "content of $CONF (check --decoy host and --domain)"; else row ok "content: $CONF"; fi
  if grep -Eqi "$FORBIDDEN" "$UNIT_FILE"; then row FAIL "content of $UNIT_FILE"; else row ok "content: $UNIT_FILE"; fi
  for f in "$BIN" "$BIN.prev"; do
    [ -f "$f" ] || continue
    if grep -aEqi 'dotvpn|payam' "$f"; then row FAIL "binary strings: $f"; else row ok "binary strings: $f"; fi
  done
  # Other files under /etc/systemd/system are the host's; report, never fail.
  while IFS= read -r f; do
    [ "$f" = "$UNIT_FILE" ] || warn "pre-existing file mentions a token (not created here): $f"
  done < <(grep -rIliE "$FORBIDDEN" /etc/systemd/system 2>/dev/null || true)
  if [ "$START" -eq 1 ] && [ "${ENROLLED:-0}" -eq 1 ]; then
    pid=$(systemctl show -p MainPID --value "$NAME.service")
    if [ -n "$pid" ] && [ "$pid" != 0 ]; then
      if ps -o args= -p "$pid" | grep -Eqi "$FORBIDDEN"; then row FAIL "ps args"; else row ok "ps args: $(ps -o args= -p "$pid")"; fi
      if ss -tlnpu 2>/dev/null | grep "pid=$pid," | grep -Eqi "$FORBIDDEN"; then row FAIL "ss -tlnpu"; else row ok "ss -tlnpu (process column: <$NAME>)"; fi
    else row FAIL "service has no main pid"; fi
    if systemctl cat "$NAME.service" | grep -Eqi "$FORBIDDEN"; then row FAIL "systemctl cat"; else row ok "systemctl cat"; fi
    if journalctl -u "$NAME.service" --no-pager -o cat -n 100 2>/dev/null | grep -Eqi "$FORBIDDEN"; then row FAIL "journald"; else row ok "journald (last 100 lines)"; fi
  fi
  [ "$bad" -eq 0 ] || die "self-audit failed: the install is in place but carries a project name (see FAIL above); fix and rerun, or --uninstall"
  log "self-audit passed"
}

remove_install() {
  # The binary owns teardown once it is installed; this fallback covers a
  # failure before that (no binary, nothing but possibly a unit/user).
  if [ -x "$BIN" ] && "$BIN" uninstall -yes >/dev/null 2>&1; then return 0; fi
  systemctl disable --now "$NAME.service" 2>/dev/null || true
  rm -f "$UNIT_FILE" "$BIN" "$BIN.prev" "$BIN.new"
  if [ "$NAME" = "dotvpn-relay" ] && [ -L /usr/local/bin/dvrelay ]; then
    case "$(readlink /usr/local/bin/dvrelay 2>/dev/null || true)" in
      "$BIN"|dotvpn-relay|/usr/local/bin/dotvpn-relay) rm -f /usr/local/bin/dvrelay ;;
    esac
  fi
  rm -rf "$CONF_DIR"
  systemctl daemon-reload
  if id "$NAME" >/dev/null 2>&1; then userdel "$NAME" 2>/dev/null || true; fi
  if getent group "$NAME" >/dev/null 2>&1; then groupdel "$NAME" 2>/dev/null || true; fi
}

case "$ACTION" in
  uninstall)
    [ -f "$UNIT_FILE" ] || [ -d "$CONF_DIR" ] || id "$NAME" >/dev/null 2>&1 || die "no install named $NAME"
    # The binary owns teardown (service, nft table, tuning, firewall, files, user).
    if [ -x "$BIN" ]; then "$BIN" uninstall -yes || die "uninstall failed; see above"
    else remove_install; fi
    log "removed $NAME. Revoke the relay at control (DELETE /v1/admin/relays/{id})."
    exit 0 ;;
  rollback)
    [ -f "$BIN.prev" ] || die "no previous version at $BIN.prev"
    cp -f "$BIN" "$BIN.rolledback"; mv -f "$BIN.prev" "$BIN"; rm -f "$BIN.rolledback"
    systemctl restart "$NAME.service"
    log "rolled back to $("$BIN" version)"
    exit 0 ;;
  upgrade)
    [ -f "$UNIT_FILE" ] || die "no install named $NAME"
    install_binary
    systemctl restart "$NAME.service"
    log "upgraded to $("$BIN" version); previous binary kept as $BIN.prev"
    [ "$LOWKEY" -eq 1 ] && { START=1; ENROLLED=1; audit; }
    exit 0 ;;
esac

[ -f "$UNIT_FILE" ] && die "an install named $NAME exists: use --upgrade, or --uninstall first"
[ -z "$DOMAIN" ] || [ "$REGISTER" -eq 1 ] || true
[ "$REGISTER" -eq 0 ] || [ -n "$DOMAIN" ] || die "--register needs --domain HOST"
[ "$REGISTER" -eq 1 ] || { [ "$DONATE" -eq 0 ] && [ -z "$EMAIL" ]; } || die "--donate and --email require --register"
if [ -n "$EMAIL" ]; then
  printf '%s' "$EMAIL" | grep -Eq '^[^@[:space:]]+@[^@[:space:]]+\.[^@[:space:]]+$' || die "--email looks invalid"
fi
printf '%s' "$CONTROL" | grep -Eq '^https://' || die "--control must be an https URL"
if [ -n "$BEAT_MODE" ]; then
  case "$BEAT_MODE" in
    disabled|normal|conservative|telemetry) ;;
    *) die "invalid --beat-mode: $BEAT_MODE" ;;
  esac
fi
if [ -n "$BW_AVG_CAP" ] || [ -n "$BW_THROTTLE" ]; then
  [ -n "$BW_AVG_CAP" ] && [ -n "$BW_THROTTLE" ] || die "--bw-avg-cap and --bw-throttle go together"
fi

if [ -n "$LISTEN" ]; then validate_listen "$LISTEN"; fi
if [ -n "$DOMAIN" ]; then check_domain_dns "$DOMAIN"; fi
check_dns_carrier
preflight_host

if [ "$SETUP_DECOY" -eq 1 ]; then
  [ -n "$DOMAIN" ] || die "--setup-decoy needs --domain DOMAIN"
  run_guided_decoy "$DOMAIN"
fi
check_decoy

# Non-interactive curated without token must fail unless --init-only.
if [ "$ACTION" = install ] && [ "$REGISTER" -eq 0 ] && [ "$INIT_ONLY" -eq 0 ] && [ "$NONINTERACTIVE" -eq 1 ]; then
  if [ -z "${ENROLL_TOKEN:-}" ] && [ "$TOKEN_STDIN" -eq 0 ]; then
    die "curated install needs ENROLL_TOKEN (or --token-stdin), --register --domain HOST, or --init-only"
  fi
fi

install_binary
# A failure before the service starts (bad token, unreachable control) removes
# what this run created, so the same command can be retried.
ROLLBACK=1
trap '[ "$ROLLBACK" -eq 0 ] || { warn "install failed: removing what it created"; remove_install; }' EXIT
ensure_user
do_init
do_setup
do_enroll
write_unit
open_ports

if [ "$START" -eq 1 ] && [ "$ENROLLED" -eq 1 ]; then
  systemctl enable --now "$NAME.service"
  sleep 2
  systemctl is-active --quiet "$NAME.service" || { journalctl -u "$NAME.service" -n 30 --no-pager; die "service failed to start"; }
  log "running"
else
  if [ "$INIT_ONLY" -eq 1 ]; then
    log "init-only complete: enroll/register then systemctl enable --now $NAME"
  elif [ "$ENROLLED" -ne 1 ]; then
    if [ "$REGISTER" -eq 1 ]; then
      warn "not registered: $BIN register -config $CONF -control URL -domain HOST   then   systemctl enable --now $NAME"
    else
      warn "not enrolled: enroll, then start. e.g. printf '%s\\n' \"\$TOKEN\" | $BIN enroll -config $CONF -control URL -token -   then   systemctl enable --now $NAME"
    fi
  fi
  START=0
fi

ROLLBACK=0
[ "$LOWKEY" -eq 1 ] && audit
if [ "$GENERATED_NAME" -eq 1 ]; then
  echo
  log "install name (shown once, needed for --upgrade/--rollback/--uninstall): $NAME"
fi
if [ -n "$DOMAIN" ]; then
  log "domain=$DOMAIN dns_carrier=$([ "$DNS_CARRIER" -eq 1 ] && echo on || echo off) listen=${LISTEN:-:443} decoy=$DECOY"
fi
log "done. Follow your host's acceptable-use policy; lowkey reduces fingerprinting and does not make a relay undetectable."

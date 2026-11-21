#!/usr/bin/env bash
# Provision a VLESS + TCP + XTLS-Vision + REALITY server on Debian 12+/Ubuntu 22.04+.
#
# Implements schemes/vless-xtls-vision-reality/server.json plus the operational
# runbook in docs/how-to/deploy-server.md:
#   verify the borrowed target -> install core -> kernel tuning -> keys ->
#   render config -> sandboxed unit -> logrotate -> start -> outside-in probe.
#
# Idempotent: re-running keeps the existing UUID, REALITY keypair and shortId so
# client configs already in the field keep working. FORCE_REGEN=1 mints new ones
# (every existing client breaks).
#
# Usage:
#   DEST=mirrors.edge.kernel.org ./deploy-reality-server.sh
#   DRY_RUN=1 DEST=mirrors.edge.kernel.org ./deploy-reality-server.sh
#
# Environment:
#   DEST            borrowed site used as realitySettings.dest (required)
#   SERVER_NAME     borrowed SNI given to clients; default: DEST
#   LISTEN_PORT     inbound port; default 443 (the only censor-safe choice)
#   MAX_RTT_MS      abort when VPS<->DEST RTT exceeds this; default 15
#   ENABLE_FIREWALL 1 = install the nftables baseline. It runs `flush ruleset`,
#                   so it is opt-in and only safe on a host with no rules worth
#                   keeping (e.g. one whose firewall is managed by cloud SG).
#   FORCE_REGEN     1 = regenerate UUID/keys/shortId even if a config exists
#   CLIENT_INFO     where to write the client credential block
#   DRY_RUN         1 = validate and render into a temp tree, change nothing
set -euo pipefail

DEST="${DEST:?set DEST to the borrowed target domain, e.g. DEST=mirrors.edge.kernel.org}"
SERVER_NAME="${SERVER_NAME:-$DEST}"
LISTEN_PORT="${LISTEN_PORT:-443}"
# The borrowed site is reached on its own port, not on ours. These differ when
# :443 belongs to a co-located web server and Xray listens on 127.0.0.1:10443.
DEST_PORT="${DEST_PORT:-443}"
MAX_RTT_MS="${MAX_RTT_MS:-15}"
ENABLE_FIREWALL="${ENABLE_FIREWALL:-0}"
FORCE_REGEN="${FORCE_REGEN:-0}"
DRY_RUN="${DRY_RUN:-0}"

log()  { printf '\033[1;34m==>\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33m[!]\033[0m %s\n' "$*" >&2; }
die()  { printf '\033[1;31m[x]\033[0m %s\n' "$*" >&2; exit 1; }
dry()  { [[ $DRY_RUN == 1 ]]; }
# Run a system-mutating command, or narrate it under DRY_RUN.
sys_do() {
  if dry; then printf '[dry-run] %s\n' "$*" >&2; else "$@"; fi
}

# A dry run renders everything below this root instead of the live filesystem,
# so the template, the JSON and the unit file are all still exercised.
STAGE=""
CREATED_STAGE=0
if dry; then
  STAGE=${STAGE_DIR:-$(mktemp -d /tmp/xray-deploy-dryrun.XXXXXX)}
  [[ -n ${STAGE_DIR:-} ]] || CREATED_STAGE=1
  trap '[[ $CREATED_STAGE == 1 ]] && rm -rf "$STAGE"' EXIT
  install -d -m 0755 "$STAGE"
fi
CONFIG_DIR=$STAGE/etc/xray
CONFIG=$CONFIG_DIR/config.json
SERVICE=xray-server.service
UNIT=$STAGE/etc/systemd/system/$SERVICE
CLIENT_INFO=${CLIENT_INFO:-$STAGE/root/xray-reality-client.txt}

dry || [[ $EUID -eq 0 ]] || die "run as root (the unit file, sysctl and service account need it)"
command -v systemctl >/dev/null || die "systemd not found; this script targets Debian/Ubuntu hosts"
dry || CLIENT_INFO=/root/xray-reality-client.txt

# ------------------------------------------------------------ 0. prerequisites
# A distro without ping cannot verify the RTT rule, which is the one constraint
# that decides whether a probe sees the relay. `ss` may also be missing on a
# minimal image; iproute2 carries it.
missing=()
for bin in curl openssl python3 ping ss; do
  command -v "$bin" >/dev/null || missing+=("$bin")
done
if ((${#missing[@]})); then
  log "Installing prerequisites: ${missing[*]}"
  sys_do apt-get update -qq
  sys_do apt-get install -y -qq curl openssl python3 iputils-ping iproute2 unzip ca-certificates
fi

# -------------------------------------------------------------- 0. preflight
log "Preflight: host identity and port state"
. /etc/os-release
log "host=$(hostname) os=$PRETTY_NAME kernel=$(uname -r)"

# A host that already terminates TLS for real sites owns :443 legitimately, so
# this is a routing decision, not an error to force through.
#
# The one listener that is not a conflict is this script's own daemon: a re-run
# is documented as safe and has to be able to restart what the previous run
# started. Both facts are decided by who owns the listening socket, so ask the
# socket — not `systemctl is-active`, which would also answer yes for a unit
# that is up but wedged on a different port.
port_listeners() { ss -ltnpH "sport = :$LISTEN_PORT" 2>/dev/null; }
is_our_listener() {
  local mainpid pid seen=0
  mainpid=$(systemctl show -p MainPID --value "$SERVICE" 2>/dev/null) || return 1
  [[ -n $mainpid && $mainpid != 0 ]] || return 1
  for pid in $(port_listeners | grep -o 'pid=[0-9]*' | cut -d= -f2 | sort -u); do
    seen=$((seen + 1))
    # A forked worker still belongs to the unit through its cgroup.
    [[ $pid == "$mainpid" ]] ||
      grep -qs "/$SERVICE\$" "/proc/$pid/cgroup" || return 1
  done
  # No pid in the socket table means the owner is unknown, not ours.
  ((seen > 0))
}
if port_listeners | grep -q .; then
  if is_our_listener; then
    log "port $LISTEN_PORT is held by $SERVICE itself; it will be restarted"
  else
    port_listeners >&2 || true
    die "port $LISTEN_PORT is already bound by another process. Share it through nginx
     SNI demultiplexing instead: docs/how-to/share-port-443-with-a-website.md (Xray
     binds 127.0.0.1:10443, then re-run with LISTEN_PORT=10443 and the site's REALITY
     dest unchanged)."
  fi
fi

# --------------------------------------------------------- 1. borrowed target
# docs/explanation/reality-target-selection.md: TLS 1.3 + h2 + clean 200 + tight
# RTT. All four are load-bearing; a target that fails one of them is a beacon.
log "Preflight: verifying REALITY target $DEST"
rtt=$(ping -c 4 -W 2 "$DEST" 2>/dev/null | tail -1 | awk -F'/' '{print $5}') || rtt=""
if [[ -z $rtt ]]; then
  # ICMP to the target is often filtered; fall back to TCP connect time, which
  # is the interval a probing engine actually measures.
  rtt=$(curl -sS -o /dev/null -m 8 -w '%{time_connect}' "https://$DEST:$DEST_PORT/" 2>/dev/null |
        awk '{printf "%.1f", $1*1000}') || rtt=""
  [[ -n $rtt ]] || die "cannot reach $DEST at all; REALITY relays probes to it, so it must be reachable from here"
  warn "ICMP filtered; using TCP connect time ~${rtt}ms as the RTT proxy"
fi
awk -v r="$rtt" -v m="$MAX_RTT_MS" 'BEGIN{exit !(r<=m)}' ||
  die "RTT ${rtt}ms to $DEST exceeds ${MAX_RTT_MS}ms: a probe would see the relay's cross-region delay"

tls_probe=$(curl -sS -o /dev/null -m 8 --tlsv1.3 --http2 \
            -w '%{http_version} %{http_code}' "https://$DEST:$DEST_PORT/") ||
  die "TLS probe to https://$DEST:$DEST_PORT/ failed"
read -r http_ver http_code <<<"$tls_probe"
[[ $http_ver == 2 ]] || die "$DEST negotiated HTTP/$http_ver, not h2; REALITY needs ALPN h2 to synthesise a handshake"
[[ $http_code == 200 ]] || die "$DEST returns HTTP $http_code at /; pick a target with a clean 200"
log "target ok: RTT ${rtt}ms, TLS 1.3, h2, HTTP $http_code"

# --------------------------------------------------------------- 2. xray core
if ! command -v xray >/dev/null; then
  log "Installing Xray core from the official release script"
  if dry; then
    printf '[dry-run] curl -L https://github.com/XTLS/Xray-install/raw/main/install-release.sh | bash -s -- install\n' >&2
    command -v xray >/dev/null || die "dry run needs a local xray binary to render and validate keys"
  else
    bash -c "$(curl -L https://github.com/XTLS/Xray-install/raw/main/install-release.sh)" @ install
  fi
fi
XRAY_BIN=$(command -v xray)
log "xray: $(xray version | head -1) at $XRAY_BIN"

# The upstream installer ships its own enabled xray.service. This scheme is
# driven by $SERVICE; leaving both enabled means two daemons racing for the same
# port and an unreproducible failure mode.
#
# Ask the filesystem, not `systemctl list-unit-files`: the unit may have been
# installed seconds ago (which is exactly what step 2 does), and systemd's unit
# list is still the cached one from before the install — it reports no such unit
# even though the file is on disk. That query is the wrong question, and the
# enablement it silently misses leaves the vendor daemon owning :443 at every
# boot. After the whole run both units are enabled and only the last one to
# start wins, which is a failure mode that surfaces as "the port is sometimes
# ours" rather than as an error here.
if [[ -f /etc/systemd/system/xray.service || -f /usr/lib/systemd/system/xray.service ||
      -f /lib/systemd/system/xray.service ]]; then
  # Tolerate an inactive or masked unit: the goal is only that it never races
  # $SERVICE for the port.
  sys_do systemctl disable --now xray.service ||
    warn "could not disable the upstream xray.service; check it by hand"
  if ! dry && systemctl is-active --quiet xray.service; then
    die "the upstream xray.service is still running; two daemons would race for :$LISTEN_PORT"
  fi
  if dry; then
    warn "upstream xray.service would be disabled; $SERVICE owns the inbound"
  else
    warn "upstream xray.service disabled; $SERVICE owns the inbound"
  fi
fi

ASSET_DIR=""
for d in /usr/local/share/xray /usr/share/xray; do
  [[ -f $d/geosite.dat || -f $d/geoip.dat ]] && { ASSET_DIR=$d; break; }
done
[[ -n $ASSET_DIR ]] || { ASSET_DIR=/usr/local/share/xray; warn "no geo asset dir found (server config needs none)"; }

# ------------------------------------------------------------ 3. kernel tuning
log "Applying BBR + socket buffer tuning"
if dry; then
  printf '[dry-run] write /etc/sysctl.d/99-xray-tuning.conf and sysctl -p it\n' >&2
else
  cat >/etc/sysctl.d/99-xray-tuning.conf <<'EOF'
# /etc/sysctl.d/99-xray-tuning.conf
# Optimized for high Bandwidth-Delay Product (BDP) cross-border transit.
net.core.default_qdisc = fq
net.ipv4.tcp_congestion_control = bbr
net.ipv4.tcp_fastopen = 3
net.core.rmem_max = 67108864
net.core.wmem_max = 67108864
net.core.rmem_default = 262144
net.core.wmem_default = 262144
net.ipv4.tcp_rmem = 4096 87380 67108864
net.ipv4.tcp_wmem = 4096 65536 67108864
net.core.somaxconn = 65535
net.core.netdev_max_backlog = 65535
net.ipv4.tcp_max_syn_backlog = 65535
net.ipv4.ip_local_port_range = 1024 65535
net.ipv4.tcp_tw_reuse = 1
net.ipv4.tcp_fin_timeout = 15
net.ipv4.tcp_max_tw_buckets = 1440000
net.ipv4.tcp_keepalive_time = 300
net.ipv4.tcp_keepalive_intvl = 15
net.ipv4.tcp_keepalive_probes = 5
net.ipv4.ip_forward = 1
net.ipv6.conf.all.forwarding = 1
net.ipv4.tcp_syncookies = 1
EOF
  sysctl -q -p /etc/sysctl.d/99-xray-tuning.conf
  modprobe tcp_bbr 2>/dev/null || true
  cc=$(sysctl -n net.ipv4.tcp_congestion_control)
  [[ $cc == bbr ]] || warn "congestion control is '$cc', not bbr (kernel module unavailable?)"
fi

# -------------------------------------------------------- 4. service account
log "Creating the unprivileged xray service account"
if ! dry; then
  id xray >/dev/null 2>&1 ||
    useradd --system --home-dir /var/lib/xray --shell /usr/sbin/nologin \
            --comment "Xray Proxy Server" xray
fi
sys_do install -d -m 0750 -o root -g xray "$CONFIG_DIR"
sys_do install -d -m 0755 -o xray -g xray /var/log/xray /var/lib/xray
# A dry run has no xray group, so the staging tree is created without ownership.
if dry; then
  install -d -m 0755 "$CONFIG_DIR"
fi

# ------------------------------------------------------------ 5. credentials
parse_pub() { sed -n 's/^[[:space:]]*\([Pp]assword[[:space:]]*([[:space:]]*[Pp]ublic[ _]*[Kk]ey[[:space:]]*)\|[Pp]ublic[ _]*[Kk]ey\)[[:space:]]*:[[:space:]]*//p'; }

if [[ $FORCE_REGEN != 1 && -f $CONFIG ]] && grep -q '"privateKey"' "$CONFIG"; then
  log "Reusing credentials from the existing $CONFIG"
  CLIENT_UUID=$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["inbounds"][0]["settings"]["clients"][0]["id"])' "$CONFIG")
  PRIVATE_KEY=$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["inbounds"][0]["streamSettings"]["realitySettings"]["privateKey"])' "$CONFIG")
  SHORT_ID=$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["inbounds"][0]["streamSettings"]["realitySettings"]["shortIds"][-1])' "$CONFIG")
  # Derive the public key from the stored private key instead of trusting a
  # cached copy: a mismatch breaks every client handshake with no server error.
  PUBLIC_KEY=$(xray x25519 -i "$PRIVATE_KEY" | parse_pub)
  [[ -n $PUBLIC_KEY ]] || die "could not derive the public key from the stored private key"
else
  log "Generating UUID, X25519 REALITY keypair and shortId"
  CLIENT_UUID=$(xray uuid)
  keys=$(xray x25519)
  PRIVATE_KEY=$(sed -n 's/^[[:space:]]*[Pp]rivate[ _]*[Kk]ey[[:space:]]*:[[:space:]]*//p' <<<"$keys")
  PUBLIC_KEY=$(parse_pub <<<"$keys")
  [[ -n ${PRIVATE_KEY:-} && -n ${PUBLIC_KEY:-} ]] || die "could not parse 'xray x25519' output: $keys"
  SHORT_ID=$(openssl rand -hex 8)
fi

# ------------------------------------------------------------------ 6. config
log "Rendering $CONFIG"
(
  umask 027
  cat >"$CONFIG" <<EOF
{
  "log": {
    "loglevel": "warning",
    "error": "/var/log/xray/error.log",
    "access": "/var/log/xray/access.log"
  },
  "inbounds": [
    {
      "listen": "0.0.0.0",
      "port": $LISTEN_PORT,
      "protocol": "vless",
      "settings": {
        "clients": [
          {
            "id": "$CLIENT_UUID",
            "flow": "xtls-rprx-vision"
          }
        ],
        "decryption": "none"
      },
      "streamSettings": {
        "network": "tcp",
        "security": "reality",
        "realitySettings": {
          "show": false,
          "dest": "$DEST:$DEST_PORT",
          "xver": 0,
          "serverNames": [
            "$SERVER_NAME"
          ],
          "privateKey": "$PRIVATE_KEY",
          "shortIds": [
            "$SHORT_ID"
          ]
        },
        "sockopt": {
          "tcpFastOpen": true
        }
      },
      "sniffing": {
        "enabled": true,
        "destOverride": ["http", "tls", "quic"]
      }
    }
  ],
  "outbounds": [
    {
      "protocol": "freedom",
      "tag": "direct",
      "streamSettings": {
        "sockopt": {
          "domainStrategy": "UseIPv4v6"
        }
      }
    },
    {
      "protocol": "blackhole",
      "tag": "blocked"
    }
  ],
  "routing": {
    "domainStrategy": "IPIfNonMatch",
    "rules": [
      {
        "type": "field",
        "protocol": ["bittorrent"],
        "outboundTag": "blocked"
      }
    ]
  }
}
EOF
)
sys_do chown root:xray "$CONFIG"
sys_do chmod 0640 "$CONFIG"

log "Validating configuration"
if dry; then
  # Redirect the log targets: the live paths need the xray user, which a dry run
  # does not create. Keep the .json suffix — Xray infers the format from it. A
  # schema error still fails here.
  drycfg=$(mktemp /tmp/xray-dryrun-config.XXXXXX.json)
  sed 's#/var/log/xray/#/tmp/#g' "$CONFIG" >"$drycfg" &&
    xray run -test -config "$drycfg" ||
    die "configuration test failed; rendered file kept at $CONFIG"
  rm -f "$drycfg"
else
  "$XRAY_BIN" run -test -config "$CONFIG" ||
    die "configuration test failed; $CONFIG left in place for inspection"
fi

# ---------------------------------------------------------------- 7. unit file
log "Installing $UNIT"
install -d -m 0755 "$(dirname "$UNIT")"
(
  umask 022
  cat >"$UNIT" <<EOF
[Unit]
Description=Xray Proxy Server Service (VLESS + Vision + REALITY)
Documentation=https://github.com/XTLS/Xray-core
After=network-online.target nss-lookup.target
Wants=network-online.target

[Service]
Type=simple
User=xray
Group=xray
WorkingDirectory=/etc/xray
Environment="XRAY_LOCATION_ASSET=$ASSET_DIR"

# Bind :443 as an unprivileged user (CAP_NET_ADMIN is for sockopt.mark on the
# client host; harmless here and keeps the two units in sync).
CapabilityBoundingSet=CAP_NET_BIND_SERVICE CAP_NET_ADMIN
AmbientCapabilities=CAP_NET_BIND_SERVICE CAP_NET_ADMIN
NoNewPrivileges=true

# LogsDirectory= owns the directory, not the files inside it: a root-run xray
# (a manual \`sudo xray run\`, or this preflight carrying \`+\`) creates
# /var/log/xray/*.log as root:root 0600 and the unprivileged main process then
# dies with \`open /var/log/xray/error.log: permission denied\` (status=23).
# Re-assert ownership before every start.
ExecStartPre=+/bin/bash -c 'install -d -m 0755 -o xray -g xray /var/log/xray; touch /var/log/xray/access.log /var/log/xray/error.log; chown xray:xray /var/log/xray/access.log /var/log/xray/error.log; chmod 0640 /var/log/xray/access.log /var/log/xray/error.log'

# Without \`+\`: the preflight must run as the service identity, otherwise it can
# read a config — or write a log — that the daemon cannot, and a permission
# defect only resurfaces later as status=23.
ExecStartPre=$XRAY_BIN run -test -config /etc/xray/config.json
ExecStart=$XRAY_BIN run -config /etc/xray/config.json

Restart=always
RestartSec=2

LogsDirectory=xray
StateDirectory=xray

ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
PrivateDevices=true
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectControlGroups=true
ProtectClock=true
RestrictNamespaces=true
RestrictSUIDSGID=true
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
LockPersonality=true
MemoryDenyWriteExecute=true
RemoveIPC=true
LimitNOFILE=1048576
TimeoutStartSec=15
TimeoutStopSec=15

[Install]
WantedBy=multi-user.target
EOF
)
sys_do chmod 0644 "$UNIT"

# ---------------------------------------------------------------- 8. logrotate
LOGROTATE=$STAGE/etc/logrotate.d/xray
log "Installing $LOGROTATE"
install -d -m 0755 "$(dirname "$LOGROTATE")"
(
  umask 022
  cat >"$LOGROTATE" <<'EOF'
/var/log/xray/*.log {
    weekly
    rotate 4
    missingok
    notifempty
    compress
    delaycompress
    postrotate
        systemctl try-restart xray-server.service 2>/dev/null || true
    endscript
}
EOF
)
sys_do chmod 0644 "$LOGROTATE"

# ------------------------------------------------------ 9. optional host firewall
if [[ $ENABLE_FIREWALL == 1 ]]; then
  log "Installing the nftables baseline (flushes the existing ruleset)"
  command -v nft >/dev/null || sys_do apt-get install -y -qq nftables
  # In a dry run this lands in the staging tree; in a real run STAGE is empty, so
  # it is already the live path and must not be copied onto itself below.
  NFT_CONF=$STAGE/etc/nftables.conf
  cat >"$NFT_CONF" <<'EOF'
#!/usr/sbin/nft -f
flush ruleset

table inet filter {
  chain input {
    type filter hook input priority filter; policy drop;
    iif "lo" accept
    ct state established,related accept
    ct state invalid drop
    ip protocol icmp accept
    ip6 nexthdr ipv6-icmp accept
    tcp dport 22 accept
    tcp dport { 80, 443 } accept
  }
  chain forward {
    type filter hook forward priority filter; policy accept;
  }
  chain output {
    type filter hook output priority filter; policy accept;
  }
}
EOF
  if dry; then
    printf '[dry-run] nft -c -f %s && install to /etc/nftables.conf && nft -f\n' "$NFT_CONF" >&2
    if command -v nft >/dev/null; then
      # nft -c needs CAP_NET_ADMIN even for a syntax check; a non-root dry run
      # should still be able to rehearse the rest of the deployment.
      if [[ $EUID -eq 0 ]]; then
        nft -c -f "$NFT_CONF"
      else
        warn "skipping nft syntax check: nft -c requires root"
      fi
    else
      warn "nft not installed; skipping syntax check"
    fi
  else
    chmod 0644 /etc/nftables.conf
    # Validate before applying: a syntax error must never leave the host with a
    # half-loaded policy that drops the SSH session mid-push.
    nft -c -f /etc/nftables.conf || die "nftables config invalid; existing ruleset untouched"
    systemctl enable --now nftables >/dev/null 2>&1 || true
    nft -f /etc/nftables.conf
  fi
else
  warn "host firewall untouched (ENABLE_FIREWALL=1 installs the nftables baseline)"
fi

# ------------------------------------------------------------------ 10. start
log "Starting $SERVICE"
sys_do systemctl daemon-reload
sys_do systemctl enable "$SERVICE"
sys_do systemctl restart "$SERVICE"

if dry; then
  log "dry run complete: rendered artifacts are under $STAGE"
else
  sleep 2
  systemctl is-active --quiet "$SERVICE" || {
    journalctl -u "$SERVICE" -n 30 --no-pager >&2
    die "$SERVICE failed to start"
  }
  ss -ltnH "sport = :$LISTEN_PORT" | grep -q . ||
    die "$SERVICE is active but nothing listens on :$LISTEN_PORT"
  log "$SERVICE active, listening on :$LISTEN_PORT"
fi

# -------------------------------------------------------------- 11. client info
PUBLIC_IP=$(curl -sS -m 8 https://api.ipify.org 2>/dev/null || true)
if [[ -z $PUBLIC_IP ]]; then
  PUBLIC_IP=$(curl -sS -m 8 https://ifconfig.me 2>/dev/null || true)
fi
if [[ -z $PUBLIC_IP ]]; then
  PUBLIC_IP=$(ip -4 route get 1.1.1.1 2>/dev/null |
              awk '{for(i=1;i<=NF;i++) if($i=="src"){print $(i+1); exit}}')
  [[ -n $PUBLIC_IP ]] || PUBLIC_IP="<SERVER_IP>"
  warn "egress IP lookup failed; using the local source address: $PUBLIC_IP"
fi

install -d -m 0755 "$(dirname "$CLIENT_INFO")"
(
  umask 077
  cat >"$CLIENT_INFO" <<EOF
# VLESS + TCP + XTLS-Vision + REALITY — client credentials
# Generated $(date -u +%Y-%m-%dT%H:%M:%SZ) on $(hostname). This is a secret.
address:     $PUBLIC_IP
port:        $LISTEN_PORT
id:          $CLIENT_UUID
flow:        xtls-rprx-vision
serverName:  $SERVER_NAME
publicKey:   $PUBLIC_KEY
shortId:     $SHORT_ID
fingerprint: chrome
EOF
)

# Outside-in deflection check: an unauthenticated visitor must receive the
# borrowed site's own TLS, never a refusal and never a self-signed certificate.
# Trust verification is only meaningful when the offered SNI is the target's own
# name; with a different SERVER_NAME the target correctly answers with a cert for
# SERVER_NAME's mismatch, which is not a defect.
if dry; then
  log "Active-probe deflection check: skipped in a dry run (no daemon listening)"
else
  log "Active-probe deflection check (unauthenticated view via loopback)"
  probe_url="https://$SERVER_NAME:$LISTEN_PORT/"
  probe_opts=(-sS -o /dev/null -m 8 --tlsv1.3 --http2
              --resolve "$SERVER_NAME:$LISTEN_PORT:127.0.0.1"
              -w '%{http_version} %{http_code}')
  if [[ $SERVER_NAME == "$DEST" ]]; then
    # cert must chain to a public root CA: that is the whole point of REALITY
    if probe=$(curl "${probe_opts[@]}" "$probe_url" 2>&1); then
      log "probe: trusted TLS handshake, HTTP version/status: $probe"
    else
      warn "probe failed to complete a trusted handshake: $probe"
      warn "REALITY relays unauthenticated probes to $DEST; check egress and $DEST health"
    fi
  else
    if probe=$(curl "${probe_opts[@]}" -k "$probe_url" 2>&1); then
      log "probe: handshake completed, HTTP version/status: $probe"
      warn "serverName '$SERVER_NAME' != dest '$DEST': the relayed certificate belongs to $DEST"
    else
      warn "probe failed: $probe"
    fi
  fi
  if subject=$(openssl s_client -connect "127.0.0.1:$LISTEN_PORT" -servername "$SERVER_NAME" \
               </dev/null 2>/dev/null | openssl x509 -noout -subject 2>/dev/null); then
    log "presented certificate ${subject#subject=}"
  fi
fi

cat <<EOF

$(printf '\033[1;32m')REALITY server ready$(printf '\033[0m')

  inbound      : $LISTEN_PORT/tcp (VLESS + Vision + REALITY)
  borrowed SNI : $SERVER_NAME  ->  $DEST:$DEST_PORT
  client creds : $CLIENT_INFO  (0600)

Next:
  1. Put those values into schemes/vless-xtls-vision-reality/client.local.json
     (git-ignored) and validate with: xray run -test -config client.local.json
  2. /etc/xray/config.json holds the REALITY private key — keep it out of git
     and out of any backup that leaves the host unencrypted.
  3. Re-run with FORCE_REGEN=1 only when every client is ready to be re-keyed.
EOF

#!/usr/bin/env bash
# fakeai-setup.sh: install the fake AI endpoint INSIDE the VM (T11c, E26). Run by Marios:
#   cd ~/panopticon && sudo ./dev/vm/fakeai-setup.sh           install or update (safe to run again)
#   cd ~/panopticon && sudo ./dev/vm/fakeai-setup.sh --remove  undo everything this script did
#   cd ~/panopticon && sudo ./dev/vm/fakeai-setup.sh off       fake DNS answers off (T14, E45)
#   cd ~/panopticon && sudo ./dev/vm/fakeai-setup.sh on        fake DNS answers on again
#   cd ~/panopticon && sudo ./dev/vm/fakeai-setup.sh status    is the fake DNS on or off?
# The first run needs the network (apt installs dnsmasq-base); start the VM WITHOUT NET_RESTRICT.
# Later runs and the endpoint itself work with NET_RESTRICT=1 (everything stays on loopback).
#
# What it touches, and nothing else (full explanation: dev/vm/SCENARIOS.md, "The fake AI endpoint"):
#   package   dnsmasq-base (binary only; Ubuntu's `dnsmasq` package would also start a system-wide
#             dnsmasq.service that fights systemd-resolved for port 53)
#   user      fakeai (system user, no login, no home)
#   files     /opt/fakeai/                      copy of edr/tools/fakeai.py + fakeai_responses/
#             /etc/fakeai/ai_domains.toml       copy of edr/config/ai_domains.toml
#             /etc/fakeai/dnsmasq.conf          rendered: answers ONLY the AI domains, on 127.10.0.53
#             /etc/fakeai/tls/fakeai.{crt,key}  self-signed certificate for the AI domains
#             /usr/local/share/ca-certificates/fakeai.crt  the public cert, trusted system-wide (E30)
#             /etc/systemd/resolved.conf.d/fakeai.conf   rendered: routes ONLY the AI domains to 127.10.0.53
#             /etc/systemd/system/fakeai.service         the HTTPS server, user fakeai, only CAP_NET_BIND_SERVICE
#             /etc/systemd/system/fakeai-dns.service     dnsmasq with the config above
#   services  fakeai, fakeai-dns (enabled, started); systemd-resolved (restarted to read the drop-in)
# off / on (T14, E45): real agents (agy) must reach the real AI servers, so `off` stops only the
# fake DNS (fakeai-dns) and removes the resolved drop-in that routes the AI domains to it. The fake
# HTTPS server, the certificate and the user stay installed, so `on` is quick and needs no network.
# It never edits /etc/hosts, /etc/resolv.conf or DNS for any name outside ai_domains.toml.
set -euo pipefail

[[ $EUID -eq 0 ]] || { echo "run with sudo: sudo $0 $*" >&2; exit 1; }

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
SRC_PY="$REPO/edr/tools/fakeai.py"
SRC_RESP="$REPO/edr/tools/fakeai_responses"
SRC_DOMAINS="$REPO/edr/config/ai_domains.toml"

OPT=/opt/fakeai
ETC=/etc/fakeai
TLS="$ETC/tls"
DROPIN=/etc/systemd/resolved.conf.d/fakeai.conf
UNIT_SRV=/etc/systemd/system/fakeai.service
UNIT_DNS=/etc/systemd/system/fakeai-dns.service
CA_FILE=/usr/local/share/ca-certificates/fakeai.crt   # E30; must end in .crt for update-ca-certificates

say() { printf '==> %s\n' "$*"; }

remove() {
  say "stopping and removing the fake AI endpoint"
  systemctl disable --now fakeai.service fakeai-dns.service 2>/dev/null || true
  rm -f "$UNIT_SRV" "$UNIT_DNS" "$DROPIN"
  rm -rf "$OPT" "$ETC"
  if [[ -f "$CA_FILE" ]]; then
    rm -f "$CA_FILE"
    update-ca-certificates   # drops the removed certificate from /etc/ssl/certs
  fi
  systemctl daemon-reload
  systemctl restart systemd-resolved
  if id fakeai >/dev/null 2>&1; then userdel fakeai; fi
  say "removed. dnsmasq-base stays installed (harmless, nothing runs it): apt-get remove dnsmasq-base"
}

# dns_switch off|on: the T14 switch. `off` stops fakeai-dns and removes the resolved drop-in, then
# restarts systemd-resolved, so the AI domains resolve through the normal DNS again. `on` writes the
# drop-in back (rendered from the installed copy of ai_domains.toml) and starts fakeai-dns. Safe to
# repeat. Needs a finished install; says so if not.
dns_switch() {
  [[ -f "$ETC/ai_domains.toml" && -f "$OPT/fakeai.py" ]] \
    || { echo "fake endpoint not installed: run 'sudo $0' first" >&2; exit 1; }
  case "$1" in
    off)
      say "fake DNS off: the AI domains resolve normally again"
      systemctl stop fakeai-dns.service
      rm -f "$DROPIN"
      ;;
    on)
      say "fake DNS on: the AI domains go to the fake endpoint"
      install -d -m 0755 "$(dirname "$DROPIN")"
      python3 -I "$OPT/fakeai.py" render-resolved --domains "$ETC/ai_domains.toml" > "$DROPIN.new"
      chmod 0644 "$DROPIN.new"
      mv "$DROPIN.new" "$DROPIN"
      systemctl start fakeai-dns.service
      ;;
  esac
  systemctl restart systemd-resolved
}

# status: "on" when the drop-in exists and fakeai-dns runs, else "off".
dns_status() {
  if [[ -f "$DROPIN" ]] && systemctl is-active --quiet fakeai-dns.service; then
    echo "fake DNS: on"
  else
    echo "fake DNS: off"
  fi
}

case "${1:-}" in
  "") ;;
  --remove) remove; exit 0 ;;
  off|on) dns_switch "$1"; dns_status; exit 0 ;;
  status) dns_status; exit 0 ;;
  *) echo "usage: sudo $0 [--remove | off | on | status]" >&2; exit 1 ;;
esac

for f in "$SRC_PY" "$SRC_DOMAINS" "$SRC_RESP/routes.toml" "$SRC_RESP/latency.toml"; do
  [[ -f "$f" ]] || { echo "missing $f: is the repo synced? (laptop: ./dev/vm/vm.sh sync)" >&2; exit 1; }
done

# 1. Packages: dnsmasq binary, openssl for the certificate. Only apt when something is missing,
#    so a second run works without the network.
need=()
command -v dnsmasq >/dev/null || need+=(dnsmasq-base)
command -v openssl >/dev/null || need+=(openssl)
if ((${#need[@]})); then
  say "installing ${need[*]} (needs the network: start the VM without NET_RESTRICT)"
  export DEBIAN_FRONTEND=noninteractive
  apt-get update -q
  apt-get install -y --no-install-recommends "${need[@]}"
fi

# 2. The service user.
if ! id fakeai >/dev/null 2>&1; then
  say "creating system user fakeai"
  useradd --system --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin fakeai
fi

# 3. Copy the code and data out of the repo (the service can't read /home, and later edits in
#    the repo don't change a running endpoint until this script runs again).
say "copying code and data to $OPT and $ETC"
install -d -m 0755 "$OPT" "$ETC"
install -m 0644 "$SRC_PY" "$OPT/fakeai.py"
rm -rf "$OPT/fakeai_responses"
install -d -m 0755 "$OPT/fakeai_responses"
install -m 0644 "$SRC_RESP"/*.toml "$SRC_RESP"/*.json "$OPT/fakeai_responses/"
install -m 0644 "$SRC_DOMAINS" "$ETC/ai_domains.toml"

# 4. Render the DNS configs (load_domains validates the file first; a bad file stops here).
say "rendering dnsmasq config and resolved drop-in"
fakeai_py() { python3 -I "$OPT/fakeai.py" "$@" --domains "$ETC/ai_domains.toml"; }
fakeai_py render-dnsmasq > "$ETC/dnsmasq.conf.new"
mv "$ETC/dnsmasq.conf.new" "$ETC/dnsmasq.conf"
install -d -m 0755 "$(dirname "$DROPIN")"
fakeai_py render-resolved > "$DROPIN.new"
chmod 0644 "$DROPIN.new"
mv "$DROPIN.new" "$DROPIN"

# 5. Self-signed certificate naming every AI domain. Made again only when the domain list changes.
names="$(fakeai_py list | awk '{print $1}' | sort | tr '\n' ' ')"
san="$(for n in $names; do printf 'DNS:%s,' "$n"; done)"; san="${san%,}"
# The directory and the certificate are world-readable, so dev and agent can pass the cert to
# clients (--cacert, SSL_CERT_FILE, NODE_EXTRA_CA_CERTS). Only the key is private.
install -d -m 0755 "$TLS"
chown root:root "$TLS" && chmod 0755 "$TLS"   # also fixes a directory made 0750 by an earlier run
if [[ ! -f "$TLS/fakeai.crt" || ! -f "$TLS/fakeai.key" || "$(cat "$TLS/names" 2>/dev/null)" != "$names" ]]; then
  say "making a self-signed certificate for: $names"
  openssl req -x509 -newkey rsa:2048 -nodes -days 365 -subj "/CN=fakeai test endpoint" \
    -addext "subjectAltName=$san" -keyout "$TLS/fakeai.key" -out "$TLS/fakeai.crt" 2>/dev/null
  printf '%s' "$names" > "$TLS/names"
fi
chown root:fakeai "$TLS/fakeai.key" && chmod 0640 "$TLS/fakeai.key"
chmod 0644 "$TLS/fakeai.crt"

# 5b. E30: trust the certificate system-wide, so clients check it as they would a real API's
#     (curl, Python's ssl defaults). Node ignores the system store: NODE_EXTRA_CA_CERTS (SCENARIOS.md).
#     Only the public certificate goes there, never the key. Updated only when it changed.
if ! cmp -s "$TLS/fakeai.crt" "$CA_FILE"; then
  say "adding the certificate to the system trust store ($CA_FILE)"
  install -m 0644 "$TLS/fakeai.crt" "$CA_FILE"
  update-ca-certificates
fi

# 6. systemd units.
say "writing systemd units"
cat > "$UNIT_DNS" <<EOF
# Written by dev/vm/fakeai-setup.sh (T11c). DNS for the fake AI endpoint: answers only the AI domains.
[Unit]
Description=fakeai DNS (dnsmasq for the AI domains only, 127.10.0.53)
# No ordering on network.target: systemd-resolved is Before=network.target, so ordering this unit
# around both would make a cycle. It binds only a loopback address and needs no network.

[Service]
# --conf-file replaces the default /etc/dnsmasq.conf; dnsmasq binds port 53 as root, then drops to nobody.
ExecStart=/usr/sbin/dnsmasq --keep-in-foreground --conf-file=$ETC/dnsmasq.conf --pid-file=/run/fakeai-dns.pid --user=nobody --group=nogroup
Restart=on-failure

[Install]
WantedBy=multi-user.target
EOF

cat > "$UNIT_SRV" <<EOF
# Written by dev/vm/fakeai-setup.sh (T11c). HTTPS fake AI endpoint on 127.10.0.x:443.
[Unit]
Description=fakeai HTTPS endpoint (canned OpenAI/Anthropic/Gemini replies)
After=network.target

[Service]
User=fakeai
Group=fakeai
ExecStart=/usr/bin/python3 -I $OPT/fakeai.py serve --domains $ETC/ai_domains.toml --responses $OPT/fakeai_responses --cert $TLS/fakeai.crt --key $TLS/fakeai.key --port 443
# Only the right to bind port 443; nothing else.
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
Restart=on-failure

[Install]
WantedBy=multi-user.target
EOF

# 7. Start everything. restart (not start) so a second run picks up changed files.
say "starting fakeai-dns, fakeai, and restarting systemd-resolved"
systemctl daemon-reload
systemctl enable fakeai-dns.service fakeai.service >/dev/null
systemctl restart fakeai-dns.service
systemctl restart fakeai.service
systemctl restart systemd-resolved

# 8. Quick self-check: each AI domain resolves to its fake address through the normal resolver.
sleep 1
ok=1
while read -r domain addr; do
  got="$(getent ahostsv4 "$domain" | awk 'NR==1{print $1}' || true)"
  if [[ "$got" == "$addr" ]]; then
    say "ok: $domain -> $got"
  else
    echo "FAIL: $domain -> '${got:-nothing}' (expected $addr)" >&2; ok=0
  fi
done < <(fakeai_py list)
systemctl is-active --quiet fakeai.service || { echo "FAIL: fakeai.service is not running (journalctl -u fakeai)" >&2; ok=0; }
((ok)) && say "done. Try: curl https://api.openai.com/v1/chat/completions -d '{}'" || exit 1

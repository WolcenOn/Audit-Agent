#!/usr/bin/env bash
set -euo pipefail
[ "$(id -u)" -eq 0 ] || { echo "run as root" >&2; exit 1; }
command -v apt-get >/dev/null 2>&1 || { echo "lab helper currently supports apt-based Ubuntu/Debian only" >&2; exit 1; }
apt-get update
DEBIAN_FRONTEND=noninteractive apt-get install -y mosquitto mosquitto-clients
cat >/etc/mosquitto/conf.d/audit-agent-lab.conf <<'CFG'
listener 1883 127.0.0.1
allow_anonymous true
persistence false
CFG
systemctl restart mosquitto
systemctl enable mosquitto >/dev/null
systemctl --no-pager --full status mosquitto | sed -n '1,12p' || true
ss -ltn | grep '127.0.0.1:1883'
echo 'Lab broker ready at mqtt://127.0.0.1:1883 (loopback only).'

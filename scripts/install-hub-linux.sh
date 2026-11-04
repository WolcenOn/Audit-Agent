#!/usr/bin/env bash
set -euo pipefail
BIN=${1:-/tmp/audit-hub}
MQTT_URL=${2:-mqtt://127.0.0.1:1883}
LISTEN=${3:-127.0.0.1:8080}
TOPIC_PREFIX=${4:-security}
install -d -m 0755 /opt/audit-hub /etc/audit-hub
install -d -m 0750 -o audit-hub -g audit-hub /var/lib/audit-hub 2>/dev/null || true
if ! id audit-hub >/dev/null 2>&1; then useradd --system --home /var/lib/audit-hub --shell /usr/sbin/nologin audit-hub; fi
install -d -m 0750 -o audit-hub -g audit-hub /var/lib/audit-hub
install -m 0755 "$BIN" /opt/audit-hub/audit-hub
# Preserve broker service credentials when the Hub is upgraded.
MQTT_USERNAME=""
MQTT_PASSWORD=""
COOKIE_SECURE="false"
SESSION_TTL_HOURS="12"
if [ -f /etc/audit-hub/environment ]; then
  MQTT_USERNAME="$(sed -n 's/^AUDIT_HUB_MQTT_USERNAME=//p' /etc/audit-hub/environment | head -n1 || true)"
  MQTT_PASSWORD="$(sed -n 's/^AUDIT_HUB_MQTT_PASSWORD=//p' /etc/audit-hub/environment | head -n1 || true)"
  COOKIE_SECURE="$(sed -n 's/^AUDIT_HUB_COOKIE_SECURE=//p' /etc/audit-hub/environment | head -n1 || true)"
  SESSION_TTL_HOURS="$(sed -n 's/^AUDIT_HUB_SESSION_TTL_HOURS=//p' /etc/audit-hub/environment | head -n1 || true)"
  [ -n "$COOKIE_SECURE" ] || COOKIE_SECURE="false"
  [ -n "$SESSION_TTL_HOURS" ] || SESSION_TTL_HOURS="12"
fi
cat >/etc/audit-hub/environment <<ENV
AUDIT_HUB_DB=/var/lib/audit-hub/hub.db
AUDIT_HUB_MQTT_URL=$MQTT_URL
AUDIT_HUB_MQTT_TOPIC_PREFIX=$TOPIC_PREFIX
AUDIT_HUB_LISTEN=$LISTEN
AUDIT_HUB_MQTT_USERNAME=$MQTT_USERNAME
AUDIT_HUB_MQTT_PASSWORD=$MQTT_PASSWORD
AUDIT_HUB_COOKIE_SECURE=$COOKIE_SECURE
AUDIT_HUB_SESSION_TTL_HOURS=$SESSION_TTL_HOURS
ENV
chmod 0640 /etc/audit-hub/environment
chown root:audit-hub /etc/audit-hub/environment
cat >/etc/systemd/system/audit-hub.service <<'UNIT'
[Unit]
Description=Audit Hub MQTT ingestion and API
After=network-online.target mosquitto.service
Wants=network-online.target

[Service]
Type=simple
User=audit-hub
Group=audit-hub
EnvironmentFile=/etc/audit-hub/environment
ExecStart=/opt/audit-hub/audit-hub
Restart=on-failure
RestartSec=3
NoNewPrivileges=true
PrivateTmp=true
ProtectHome=true
ProtectSystem=strict
ReadWritePaths=/var/lib/audit-hub
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectControlGroups=true

[Install]
WantedBy=multi-user.target
UNIT
systemctl daemon-reload
systemctl enable audit-hub.service >/dev/null
systemctl restart audit-hub.service
sleep 1
systemctl is-active --quiet audit-hub.service
curl -fsS http://${LISTEN}/health

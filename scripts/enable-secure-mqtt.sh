#!/usr/bin/env bash
set -euo pipefail
[ "$(id -u)" -eq 0 ] || { echo "run as root" >&2; exit 1; }
command -v mosquitto_passwd >/dev/null 2>&1 || { echo "mosquitto_passwd is required" >&2; exit 1; }
[ -f /etc/audit-agent/environment ] || { echo "missing /etc/audit-agent/environment" >&2; exit 1; }
[ -f /etc/audit-hub/environment ] || { echo "missing /etc/audit-hub/environment" >&2; exit 1; }

set -a
. /etc/audit-agent/environment
set +a
AGENT_ID="${AUDIT_AGENT_ID:-}"
AGENT_SECRET="${AUDIT_AGENT_TOKEN:-}"
[ -n "$AGENT_ID" ] || { echo "agent is not enrolled: AUDIT_AGENT_ID missing" >&2; exit 1; }
[ -n "$AGENT_SECRET" ] || { echo "agent is not enrolled: AUDIT_AGENT_TOKEN missing" >&2; exit 1; }

PASSWD_FILE=/etc/mosquitto/audit-agent.passwd
ACL_FILE=/etc/mosquitto/audit-agent.acl
CONF_FILE=/etc/mosquitto/conf.d/audit-agent-secure.conf
if [ ! -f "$PASSWD_FILE" ]; then
  install -m 0600 -o root -g root /dev/null "$PASSWD_FILE" 2>/dev/null || touch "$PASSWD_FILE"
fi
# Mosquitto 2.x drops privileges to the `mosquitto` user before reading auth
# files. Keep root ownership (to satisfy strict ownership checks) and grant the
# broker read-only access using a POSIX ACL instead of changing file ownership.
if ! command -v setfacl >/dev/null 2>&1; then
  if command -v apt-get >/dev/null 2>&1; then
    DEBIAN_FRONTEND=noninteractive apt-get update -qq
    DEBIAN_FRONTEND=noninteractive apt-get install -y -qq acl
  elif command -v dnf >/dev/null 2>&1; then
    dnf install -y acl
  elif command -v yum >/dev/null 2>&1; then
    yum install -y acl
  else
    echo "setfacl is required to secure Mosquitto auth files" >&2
    exit 1
  fi
fi
chown root:root "$PASSWD_FILE"
chmod 0600 "$PASSWD_FILE"

# Preserve the Hub MQTT secret across upgrades; generate once if absent.
HUB_USER="audit-hub"
HUB_SECRET="$(sed -n 's/^AUDIT_HUB_MQTT_PASSWORD=//p' /etc/audit-hub/environment | head -n1 || true)"
if [ -z "$HUB_SECRET" ]; then
  HUB_SECRET="hub_$(openssl rand -hex 32)"
fi

mosquitto_passwd -b "$PASSWD_FILE" "$HUB_USER" "$HUB_SECRET" >/dev/null
mosquitto_passwd -b "$PASSWD_FILE" "$AGENT_ID" "$AGENT_SECRET" >/dev/null
chown root:root "$PASSWD_FILE"
chmod 0600 "$PASSWD_FILE"
setfacl -b "$PASSWD_FILE"
setfacl -m u:mosquitto:r-- "$PASSWD_FILE"

cat >"$ACL_FILE" <<'ACL'
# Hub is an ingestion-only service account.
user audit-hub
topic read security/+/status
topic read security/+/events

# Every enrolled agent can publish only inside the namespace matching its
# authenticated MQTT username. %u is the Mosquitto username substitution.
pattern write security/%u/status
pattern write security/%u/events
ACL
chown root:root "$ACL_FILE"
chmod 0600 "$ACL_FILE"
setfacl -b "$ACL_FILE"
setfacl -m u:mosquitto:r-- "$ACL_FILE"

cat >"$CONF_FILE" <<EOF2
listener 1883 127.0.0.1
allow_anonymous false
password_file $PASSWD_FILE
acl_file $ACL_FILE
persistence false
EOF2
chmod 0644 "$CONF_FILE"

# Disable the old anonymous lab listener if present to avoid duplicate listeners.
rm -f /etc/mosquitto/conf.d/audit-agent-lab.conf

# Preserve existing Hub settings while replacing MQTT service credentials.
TMP="$(mktemp)"
grep -vE '^(AUDIT_HUB_MQTT_USERNAME|AUDIT_HUB_MQTT_PASSWORD)=' /etc/audit-hub/environment >"$TMP" || true
{
  cat "$TMP"
  printf 'AUDIT_HUB_MQTT_USERNAME=%s\n' "$HUB_USER"
  printf 'AUDIT_HUB_MQTT_PASSWORD=%s\n' "$HUB_SECRET"
} >/etc/audit-hub/environment
rm -f "$TMP"
chmod 0640 /etc/audit-hub/environment
chown root:audit-hub /etc/audit-hub/environment

systemctl restart mosquitto
systemctl restart audit-hub.service
systemctl restart audit-agent-publisher.service
sleep 2
systemctl is-active --quiet mosquitto
systemctl is-active --quiet audit-hub.service
systemctl is-active --quiet audit-agent-publisher.service

echo "Secure MQTT enabled"
echo "agent_id=$AGENT_ID"
echo "hub_user=$HUB_USER"
echo "listener=127.0.0.1:1883"

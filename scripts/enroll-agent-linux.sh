#!/usr/bin/env bash
set -euo pipefail
TOKEN="${ENROLLMENT_TOKEN:?ENROLLMENT_TOKEN required}"
HUB_URL="${HUB_URL:-http://127.0.0.1:8080}"
ENV_FILE="/etc/audit-agent/environment"
[ -f "$ENV_FILE" ] || { echo "missing $ENV_FILE" >&2; exit 1; }
HOSTNAME_VALUE="$(hostname -f 2>/dev/null || hostname)"
PRIVATE_IP="$(hostname -I 2>/dev/null | awk '{print $1}')"
PUBLIC_IP=""
CLOUD_PROVIDER=""
CLOUD_INSTANCE_ID=""
# Best-effort AWS IMDSv2 metadata. Failure is harmless on non-AWS systems.
IMDS_TOKEN="$(curl -fsS --max-time 1 -X PUT -H 'X-aws-ec2-metadata-token-ttl-seconds: 60' http://169.254.169.254/latest/api/token 2>/dev/null || true)"
if [ -n "$IMDS_TOKEN" ]; then
  CLOUD_PROVIDER="aws"
  CLOUD_INSTANCE_ID="$(curl -fsS --max-time 1 -H "X-aws-ec2-metadata-token: $IMDS_TOKEN" http://169.254.169.254/latest/meta-data/instance-id 2>/dev/null || true)"
  PUBLIC_IP="$(curl -fsS --max-time 1 -H "X-aws-ec2-metadata-token: $IMDS_TOKEN" http://169.254.169.254/latest/meta-data/public-ipv4 2>/dev/null || true)"
fi
PAYLOAD="$(python3 - "$TOKEN" "$HOSTNAME_VALUE" "$PRIVATE_IP" "$PUBLIC_IP" "$CLOUD_PROVIDER" "$CLOUD_INSTANCE_ID" <<'PY'
import json,sys
print(json.dumps({"token":sys.argv[1],"hostname":sys.argv[2],"private_ip":sys.argv[3],"public_ip":sys.argv[4],"cloud_provider":sys.argv[5],"cloud_instance_id":sys.argv[6]}))
PY
)"
RESP="$(curl -fsS -H 'Content-Type: application/json' -d "$PAYLOAD" "$HUB_URL/api/v1/enroll")"
AGENT_ID="$(python3 -c 'import json,sys; print(json.load(sys.stdin)["agent_id"])' <<<"$RESP")"
AGENT_SECRET="$(python3 -c 'import json,sys; print(json.load(sys.stdin)["agent_secret"])' <<<"$RESP")"
DISPLAY_NAME="$(python3 -c 'import json,sys; print(json.load(sys.stdin)["display_name"])' <<<"$RESP")"
TMP="$(mktemp)"
# Preserve all existing configuration while replacing any previous identity.
grep -vE '^(AUDIT_AGENT_ID|AUDIT_AGENT_TOKEN)=' "$ENV_FILE" > "$TMP" || true
{
  cat "$TMP"
  printf 'AUDIT_AGENT_ID=%s\n' "$AGENT_ID"
  printf 'AUDIT_AGENT_TOKEN=%s\n' "$AGENT_SECRET"
} > "$ENV_FILE"
rm -f "$TMP"
chmod 0640 "$ENV_FILE"
if getent group audit-agent >/dev/null 2>&1; then chown root:audit-agent "$ENV_FILE"; fi
# In the current co-located broker mode, provision the newly enrolled identity
# immediately when secure MQTT has already been enabled. Remote broker
# provisioning will move to the central control plane in the next phase.
if command -v mosquitto_passwd >/dev/null 2>&1 && [ -f /etc/mosquitto/audit-agent.passwd ]; then
  mosquitto_passwd -b /etc/mosquitto/audit-agent.passwd "$AGENT_ID" "$AGENT_SECRET" >/dev/null
  chown root:mosquitto /etc/mosquitto/audit-agent.passwd 2>/dev/null || true
  chmod 0640 /etc/mosquitto/audit-agent.passwd
  systemctl reload mosquitto 2>/dev/null || systemctl restart mosquitto 2>/dev/null || true
fi
systemctl restart audit-agent-publisher.service 2>/dev/null || true
printf '%s\n' "$RESP"

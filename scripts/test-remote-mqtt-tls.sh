#!/usr/bin/env bash
set -u
AGENT_ID="${1:-}"
BROKER_HOST="${2:-}"
PORT="${3:-18140}"
pass=0; fail=0
ok(){ printf 'PASS  %-38s %s\n' "$1" "$2"; pass=$((pass+1)); }
bad(){ printf 'FAIL  %-38s %s\n' "$1" "$2"; fail=$((fail+1)); }

if [ -z "$AGENT_ID" ] || [ -z "$BROKER_HOST" ]; then echo "usage: $0 <agent-id> <broker-host> [test-port]" >&2; exit 2; fi
ENV=/etc/audit-agent/environment
CA=/etc/audit-agent/credentials/ca.crt
CERT=/etc/audit-agent/credentials/client.crt
KEY=/etc/audit-agent/credentials/client.key
if grep -q "^AUDIT_AGENT_MQTT_URL=tls://$BROKER_HOST:8883$" "$ENV" && [ -s "$CA" ] && [ -s "$CERT" ] && [ -s "$KEY" ]; then ok "Agent remote TLS configuration" "tls://$BROKER_HOST:8883"; else bad "Agent remote TLS configuration" "TLS environment/certificates missing"; fi
CN="$(openssl x509 -in "$CERT" -noout -subject -nameopt RFC2253 2>/dev/null || true)"
case "$CN" in *"CN=$AGENT_ID"*) ok "Client certificate identity" "$AGENT_ID";; *) bad "Client certificate identity" "$CN";; esac
if openssl verify -CAfile "$CA" "$CERT" >/dev/null 2>&1; then ok "Client certificate chain" "verified by Audit Agent CA"; else bad "Client certificate chain" "verification failed"; fi
if systemctl is-active --quiet audit-agent-publisher.service; then ok "Publisher service" "active"; else bad "Publisher service" "inactive"; fi
STATUS="$(auditctl status 2>/dev/null || true)"
if echo "$STATUS" | grep -q '"state": "online"'; then ok "Remote MQTT connection" "publisher reports online"; else bad "Remote MQTT connection" "publisher not online"; fi

# mTLS must reject a client which has the CA but no client certificate.
if command -v mosquitto_pub >/dev/null 2>&1; then
  mosquitto_pub -h "$BROKER_HOST" -p 8883 --cafile "$CA" -t "security/$AGENT_ID/events" -m '{}' -q 1 >/tmp/audit-no-cert.out 2>&1
  rc=$?
  if [ "$rc" -ne 0 ]; then ok "Client certificate required" "connection without certificate rejected"; else bad "Client certificate required" "broker accepted client without certificate"; fi
  rm -f /tmp/audit-no-cert.out
else
  bad "Client certificate required" "mosquitto_pub not installed"
fi
printf 'PASS=%d FAIL=%d\n' "$pass" "$fail"
[ "$fail" -eq 0 ]

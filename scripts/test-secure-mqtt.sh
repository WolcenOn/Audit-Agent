#!/usr/bin/env bash
set -euo pipefail
PASS=0
FAIL=0
ok(){ printf 'PASS  %-34s %s\n' "$1" "$2"; PASS=$((PASS+1)); }
bad(){ printf 'FAIL  %-34s %s\n' "$1" "$2"; FAIL=$((FAIL+1)); }

[ -f /etc/audit-agent/environment ] || { echo 'missing agent environment' >&2; exit 1; }
[ -f /etc/audit-hub/environment ] || { echo 'missing hub environment' >&2; exit 1; }
set -a
. /etc/audit-agent/environment
. /etc/audit-hub/environment
set +a
AID="${AUDIT_AGENT_ID:-}"
ASECRET="${AUDIT_AGENT_TOKEN:-}"
HUSER="${AUDIT_HUB_MQTT_USERNAME:-}"
HSECRET="${AUDIT_HUB_MQTT_PASSWORD:-}"
PREFIX="${AUDIT_AGENT_MQTT_TOPIC_PREFIX:-security}"
[ -n "$AID" ] && [ -n "$ASECRET" ] && [ -n "$HUSER" ] && [ -n "$HSECRET" ] || { echo 'secure MQTT credentials missing' >&2; exit 1; }

if grep -q '^allow_anonymous false' /etc/mosquitto/conf.d/audit-agent-secure.conf 2>/dev/null; then ok 'Anonymous MQTT disabled' 'allow_anonymous=false'; else bad 'Anonymous MQTT disabled' 'secure broker config missing'; fi

# Do not race a non-retained test event against the Hub reconnect/subscription.
HUB_READY=0
for _ in $(seq 1 20); do
  if curl -fsS http://127.0.0.1:8080/health 2>/dev/null | grep -q '"mqtt_ready":true'; then HUB_READY=1; break; fi
  sleep 1
done
if [ "$HUB_READY" -eq 1 ]; then ok 'Hub MQTT subscription ready' 'health mqtt_ready=true'; else bad 'Hub MQTT subscription ready' 'Hub did not report mqtt_ready=true'; fi

# Hub service account must be able to read the retained agent status.
if mosquitto_sub -V mqttv5 -h 127.0.0.1 -p 1883 -u "$HUSER" -P "$HSECRET" -t "$PREFIX/$AID/status" -q 1 -C 1 -W 4 >/tmp/audit-mqtt-hub-read.out 2>/tmp/audit-mqtt-hub-read.err; then
  ok 'Hub MQTT read credential' 'retained agent status readable'
else
  bad 'Hub MQTT read credential' "$(tr '\n' ' ' </tmp/audit-mqtt-hub-read.err)"
fi

# Legitimate publish: emit a well-formed synthetic event into the agent's namespace.
EID="mqtt-auth-$(date +%s)-$$"
NOW="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
PAYLOAD="{\"schema\":\"1.0\",\"event_id\":\"$EID\",\"agent_id\":\"$AID\",\"timestamp\":\"$NOW\",\"category\":\"transport\",\"type\":\"MQTT_AUTH_TEST\",\"severity\":\"INFO\",\"subject\":{\"kind\":\"mqtt\",\"id\":\"$AID\"}}"
if mosquitto_pub -V mqttv5 -h 127.0.0.1 -p 1883 -u "$AID" -P "$ASECRET" -t "$PREFIX/$AID/events" -q 1 -m "$PAYLOAD" >/tmp/audit-mqtt-own.out 2>/tmp/audit-mqtt-own.err; then
  INGESTED=0
  for _ in $(seq 1 10); do
    if curl -fsS 'http://127.0.0.1:8080/api/v1/events?type=MQTT_AUTH_TEST&limit=20' | grep -q "$EID"; then INGESTED=1; break; fi
    sleep 1
  done
  if [ "$INGESTED" -eq 1 ]; then
    ok 'Agent own-topic publish' "$PREFIX/$AID/events accepted and ingested"
  else
    bad 'Agent own-topic publish' 'broker accepted but Hub did not ingest test event within 10s'
  fi
else
  bad 'Agent own-topic publish' "$(tr '\n' ' ' </tmp/audit-mqtt-own.err)"
fi

# Cross-agent impersonation must not reach the Hub, even if the client remains connected.
OTHER="00000000-0000-4000-8000-$(printf '%012d' $$)"
XEID="mqtt-cross-$(date +%s)-$$"
XPAYLOAD="{\"schema\":\"1.0\",\"event_id\":\"$XEID\",\"agent_id\":\"$OTHER\",\"timestamp\":\"$NOW\",\"category\":\"transport\",\"type\":\"MQTT_CROSS_TOPIC_TEST\",\"severity\":\"HIGH\",\"subject\":{\"kind\":\"mqtt\",\"id\":\"$OTHER\"}}"
set +e
mosquitto_pub -V mqttv5 -h 127.0.0.1 -p 1883 -u "$AID" -P "$ASECRET" -t "$PREFIX/$OTHER/events" -q 1 -m "$XPAYLOAD" >/tmp/audit-mqtt-cross.out 2>/tmp/audit-mqtt-cross.err
CROSS_RC=$?
set -e
sleep 1
if ! curl -fsS 'http://127.0.0.1:8080/api/v1/events?type=MQTT_CROSS_TOPIC_TEST&limit=20' | grep -q "$XEID"; then
  ok 'Cross-agent ACL isolation' "impersonation blocked (client rc=$CROSS_RC)"
else
  bad 'Cross-agent ACL isolation' 'unauthorized cross-agent event reached Hub'
fi

# Invalid password must be rejected at CONNECT.
set +e
mosquitto_pub -V mqttv5 -h 127.0.0.1 -p 1883 -u "$AID" -P 'definitely-wrong-secret' -t "$PREFIX/$AID/events" -q 1 -m '{}' >/tmp/audit-mqtt-badpass.out 2>/tmp/audit-mqtt-badpass.err
BAD_RC=$?
set -e
if [ "$BAD_RC" -ne 0 ]; then ok 'Invalid credential rejected' "CONNECT rejected (rc=$BAD_RC)"; else bad 'Invalid credential rejected' 'wrong password was accepted'; fi

# Anonymous client must be rejected.
set +e
mosquitto_pub -V mqttv5 -h 127.0.0.1 -p 1883 -t "$PREFIX/$AID/events" -q 1 -m '{}' >/tmp/audit-mqtt-anon.out 2>/tmp/audit-mqtt-anon.err
ANON_RC=$?
set -e
if [ "$ANON_RC" -ne 0 ]; then ok 'Anonymous client rejected' "CONNECT rejected (rc=$ANON_RC)"; else bad 'Anonymous client rejected' 'anonymous publish was accepted'; fi

# The real publisher and Hub should remain healthy after negative tests.
if systemctl is-active --quiet mosquitto.service && systemctl is-active --quiet audit-agent-publisher.service && systemctl is-active --quiet audit-hub.service; then ok 'MQTT services healthy' 'broker, publisher and Hub active'; else bad 'MQTT services healthy' 'broker, publisher or Hub inactive'; fi

rm -f /tmp/audit-mqtt-{hub-read,own,cross,badpass,anon}.{out,err} 2>/dev/null || true
printf 'PASS=%d FAIL=%d\n' "$PASS" "$FAIL"
[ "$FAIL" -eq 0 ]

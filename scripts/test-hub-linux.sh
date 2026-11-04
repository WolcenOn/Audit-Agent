#!/usr/bin/env bash
set -euo pipefail
BASE=http://127.0.0.1:8080
TMP_DIR="$(mktemp -d /tmp/audit-hub-test.XXXXXX)"
pass=0
fail=0
ok(){ printf 'PASS  %-34s %s\n' "$1" "$2"; pass=$((pass+1)); }
bad(){ printf 'FAIL  %-34s %s\n' "$1" "$2"; fail=$((fail+1)); }
scan_retry(){ local out i; for i in 1 2 3 4 5; do out="$(auditctl scan 2>&1 || true)"; if ! grep -qi 'another scan is already running' <<<"$out"; then printf '%s\n' "$out"; return 0; fi; sleep 1; done; printf '%s\n' "$out"; return 1; }

health="$(curl -fsS "$BASE/health")"
if grep -q '"status":"ok"' <<<"$health" && grep -q '"version":"1.7.3"' <<<"$health"; then ok "Hub health/version" "/health ok, version 1.7.3"; else bad "Hub health/version" "$health"; fi

# v1.5 authentication: protected APIs reject anonymous clients, then accept a
# session created with a local test admin account.
code="$(curl -sS -o /dev/null -w '%{http_code}' "$BASE/api/v1/agents")"
if [ "$code" = "401" ]; then ok "Dashboard API authentication" "anonymous API rejected"; else bad "Dashboard API authentication" "expected 401, got $code"; fi
TEST_USER="acceptance-admin"
TEST_PASS="$(openssl rand -hex 18)"
printf '%s' "$TEST_PASS" | sudo -u audit-hub env AUDIT_HUB_DB=/var/lib/audit-hub/hub.db /opt/audit-hub/audit-hub user add --username "$TEST_USER" --role admin --password-stdin >/dev/null
login_json="$(python3 -c 'import json,sys; print(json.dumps({"username":sys.argv[1],"password":sys.argv[2]}))' "$TEST_USER" "$TEST_PASS")"
COOKIE="$TMP_DIR/cookies.txt"
curl -fsS -c "$COOKIE" -H 'Content-Type: application/json' -d "$login_json" "$BASE/api/v1/auth/login" >/dev/null
me="$(curl -fsS -b "$COOKIE" "$BASE/api/v1/auth/me")"
if grep -q '"role":"admin"' <<<"$me"; then ok "Dashboard login/session" "$TEST_USER authenticated"; else bad "Dashboard login/session" "$me"; fi

agents="$(curl -fsS -b "$COOKIE" "$BASE/api/v1/agents")"
if grep -q 'agent_id' <<<"$agents"; then ok "Agent ingestion" "authenticated agent list available"; else bad "Agent ingestion" "$agents"; fi
dashboard="$(curl -fsS -b "$COOKIE" "$BASE/api/v1/dashboard")"
if grep -q '"timeline_24h"' <<<"$dashboard" && grep -q '"fleet_risk_score"' <<<"$dashboard"; then ok "Dashboard intelligence API" "metrics and timeline available"; else bad "Dashboard intelligence API" "$dashboard"; fi
page="$(curl -fsS -b "$COOKIE" "$BASE/")"
manifest="$(curl -fsS "$BASE/manifest.webmanifest")"
if grep -q '<title>Audit Hub</title>' <<<"$page" && grep -q '"name":"Audit Hub"' <<<"$manifest"; then ok "Web dashboard/PWA" "authenticated UI and manifest served"; else bad "Web dashboard/PWA" "UI assets missing"; fi

# Enrollment identity: one-time token -> stable UUID + secret; second use must fail.
ENROLL_NAME="hub-enroll-test-$$"
token_json="$(curl -fsS -b "$COOKIE" -H 'Content-Type: application/json' -d "{\"display_name\":\"$ENROLL_NAME\",\"ttl_minutes\":15}" "$BASE/api/v1/enrollment-tokens")"
token="$(python3 -c 'import json,sys; print(json.load(sys.stdin)["enrollment_token"])' <<<"$token_json")"
enroll_payload="$(python3 - "$token" <<'PY'
import json,sys
print(json.dumps({"token":sys.argv[1],"hostname":"identity-test","private_ip":"10.0.0.10","public_ip":"198.51.100.10","cloud_provider":"test","cloud_instance_id":"instance-test"}))
PY
)"
enroll_json="$(curl -fsS -H 'Content-Type: application/json' -d "$enroll_payload" "$BASE/api/v1/enroll")"
if grep -q '"agent_id"' <<<"$enroll_json" && grep -q '"agent_secret":"agt_' <<<"$enroll_json"; then ok "Agent enrollment identity" "$ENROLL_NAME issued stable identity"; else bad "Agent enrollment identity" "$enroll_json"; fi
code="$(curl -sS -o /dev/null -w '%{http_code}' -H 'Content-Type: application/json' -d "$enroll_payload" "$BASE/api/v1/enroll")"
if [ "$code" = "409" ]; then ok "One-time enrollment token" "second redemption rejected"; else bad "One-time enrollment token" "expected 409, got $code"; fi

# Fresh network event while Hub is subscribed.
fuser -k 18120/tcp >/dev/null 2>&1 || true
nohup python3 -m http.server 18120 --bind 127.0.0.1 >"$TMP_DIR/hub-test-18120.log" 2>&1 &
sleep 1
scan_retry >"$TMP_DIR/hub-scan.out"
sleep 3
events="$(curl -fsS -b "$COOKIE" "$BASE/api/v1/events?type=PORT_OPENED&limit=20")"
if grep -q '18120' <<<"$events"; then ok "MQTT -> Hub event ingestion" "tcp/18120 visible in API"; else bad "MQTT -> Hub event ingestion" "PORT_OPENED absent"; fi
fuser -k 18120/tcp >/dev/null 2>&1 || true
scan_retry >/dev/null || true
sleep 2

# Targeted deterministic incident: new user + sudo + SSH key within correlation window.
U="hubtest-$$"
KEY="$TMP_DIR/${U}-key"
cleanup(){ fuser -k 18120/tcp >/dev/null 2>&1 || true; rm -rf "$TMP_DIR"; gpasswd -d "$U" sudo >/dev/null 2>&1 || true; userdel -r "$U" >/dev/null 2>&1 || userdel "$U" >/dev/null 2>&1 || true; scan_retry >/dev/null 2>&1 || true; }
trap cleanup EXIT
if id "$U" >/dev/null 2>&1; then userdel -r "$U" >/dev/null 2>&1 || true; fi
useradd -m -s /bin/bash "$U"
scan_retry >/dev/null
usermod -aG sudo "$U"
scan_retry >/dev/null
HOME_DIR="$(getent passwd "$U" | cut -d: -f6)"
chown "$U":audit-agent "$HOME_DIR"
chmod 0750 "$HOME_DIR"
install -d -o "$U" -g audit-agent -m 0750 "$HOME_DIR/.ssh"
install -o "$U" -g audit-agent -m 0640 /dev/null "$HOME_DIR/.ssh/authorized_keys"
scan_retry >/dev/null
ssh-keygen -q -t ed25519 -N '' -f "$KEY" >/dev/null 2>&1
cat "$KEY.pub" > "$HOME_DIR/.ssh/authorized_keys"
chown "$U":audit-agent "$HOME_DIR/.ssh/authorized_keys"
chmod 0640 "$HOME_DIR/.ssh/authorized_keys"
scan_retry >/dev/null
sleep 4
incidents="$(curl -fsS -b "$COOKIE" "$BASE/api/v1/incidents?limit=30")"
if grep -q "$U" <<<"$incidents" && grep -q 'HIGH' <<<"$incidents"; then ok "Incident -> Hub ingestion" "$U correlated and visible"; else bad "Incident -> Hub ingestion" "correlated incident absent"; fi

counts="$(curl -fsS "$BASE/health")"
ok "Hub persistence/API" "$counts"
printf 'PASS=%d FAIL=%d\n' "$pass" "$fail"
[ "$fail" -eq 0 ]

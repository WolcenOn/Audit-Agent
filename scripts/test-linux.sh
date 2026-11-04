#!/usr/bin/env bash
set -uo pipefail

PROFILE="safe"
TEST_PORT="18080"
KEEP_ARTIFACTS="false"
REPORT_FILE=""

usage() {
  cat <<USAGE
Audit Agent acceptance test harness

Usage: sudo bash test-linux.sh [options]
  --profile safe|extended|sensitive   Test profile (default: safe)
  --port N                            Loopback TCP port for network test (default: 18080)
  --report FILE                       Write JSON summary to FILE
  --keep-artifacts                    Keep temporary test user/process artifacts on failure
  -h, --help                          Show help

Profiles:
  safe       Read-only checks + loopback PORT_OPENED/PORT_CLOSED test.
  extended   safe + temporary USER_CREATED/USER_REMOVED and SUDO_GRANTED/SUDO_REMOVED.
  sensitive  extended + future sensitive tests when implemented. Currently these remain SKIP.
USAGE
}

while [ $# -gt 0 ]; do
  case "$1" in
    --profile) PROFILE="${2:-}"; shift 2 ;;
    --port) TEST_PORT="${2:-}"; shift 2 ;;
    --report) REPORT_FILE="${2:-}"; shift 2 ;;
    --keep-artifacts) KEEP_ARTIFACTS="true"; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown option: $1" >&2; usage; exit 2 ;;
  esac
done

case "$PROFILE" in safe|extended|sensitive) ;; *) echo "Invalid profile: $PROFILE" >&2; exit 2 ;; esac
case "$TEST_PORT" in ''|*[!0-9]*) echo "Invalid port: $TEST_PORT" >&2; exit 2 ;; esac
[ "$TEST_PORT" -ge 1024 ] && [ "$TEST_PORT" -le 65535 ] || { echo "Use an unprivileged port 1024-65535" >&2; exit 2; }

PASS=0; FAIL=0; SKIP=0; WARN=0
NAMES=(); STATES=(); DETAILS=()
TMP_USER="aatest-$$"
HTTP_PID=""
PROBE_FILE="/var/lib/audit-agent/.audit-agent-probe"
KEY_BASE="/tmp/audit-agent-test-key-$$"
POLICY_FILE="/etc/audit-agent/policy.yaml"
POLICY_BACKUP="/tmp/audit-agent-policy-backup-$$.yaml"
TEST_SERVICE="audit-agent-test-$$.service"
TEST_SERVICE_FILE="/run/systemd/system/$TEST_SERVICE"

record() {
  local state="$1" name="$2" detail="${3:-}"
  NAMES+=("$name"); STATES+=("$state"); DETAILS+=("$detail")
  case "$state" in
    PASS) PASS=$((PASS+1)); printf '\033[32mPASS\033[0m  %-32s %s\n' "$name" "$detail" ;;
    FAIL) FAIL=$((FAIL+1)); printf '\033[31mFAIL\033[0m  %-32s %s\n' "$name" "$detail" ;;
    SKIP) SKIP=$((SKIP+1)); printf '\033[33mSKIP\033[0m  %-32s %s\n' "$name" "$detail" ;;
    WARN) WARN=$((WARN+1)); printf '\033[33mWARN\033[0m  %-32s %s\n' "$name" "$detail" ;;
  esac
}

cleanup() {
  if [ -n "$HTTP_PID" ] && kill -0 "$HTTP_PID" 2>/dev/null; then kill "$HTTP_PID" 2>/dev/null || true; wait "$HTTP_PID" 2>/dev/null || true; fi
  if [ "$KEEP_ARTIFACTS" != "true" ]; then
    rm -f "$PROBE_FILE" "$KEY_BASE" "$KEY_BASE.pub" >/dev/null 2>&1 || true
    if [ -f "$TEST_SERVICE_FILE" ]; then systemctl stop "$TEST_SERVICE" >/dev/null 2>&1 || true; rm -f "$TEST_SERVICE_FILE"; systemctl daemon-reload >/dev/null 2>&1 || true; fi
    if [ -f "$POLICY_BACKUP" ]; then cp -f "$POLICY_BACKUP" "$POLICY_FILE"; chown root:audit-agent "$POLICY_FILE" 2>/dev/null || true; chmod 0640 "$POLICY_FILE" 2>/dev/null || true; rm -f "$POLICY_BACKUP"; auditctl scan >/dev/null 2>&1 || true; fi
    if id "$TMP_USER" >/dev/null 2>&1; then
      gpasswd -d "$TMP_USER" sudo >/dev/null 2>&1 || true
      userdel -r "$TMP_USER" >/dev/null 2>&1 || userdel "$TMP_USER" >/dev/null 2>&1 || true
    fi
  fi
}
trap cleanup EXIT INT TERM

run_scan() { auditctl scan >/tmp/audit-agent-test-scan.log 2>&1; }
changes() { auditctl changes 2>/dev/null || true; }
has_event() { local type="$1" subject="$2"; changes | grep -F "$type" | grep -F "$subject" >/dev/null 2>&1; }

printf '\n=== Audit Agent acceptance tests ===\n'
printf 'Host:    %s\n' "$(hostname -f 2>/dev/null || hostname)"
printf 'Profile: %s\n' "$PROFILE"
printf 'UTC:     %s\n\n' "$(date -u +%FT%TZ)"

if [ "$(id -u)" -ne 0 ]; then echo "Run with sudo/root." >&2; exit 2; fi

# Core installation / operations
if command -v auditctl >/dev/null 2>&1; then record PASS "CLI installed" "$(command -v auditctl)"; else record FAIL "CLI installed" "auditctl not found"; fi
if [ -x /opt/audit-agent/audit-agent ]; then
  VER="$(auditctl version 2>/dev/null | head -1 || true)"
  record PASS "Agent binary/version" "$VER"
else record FAIL "Agent binary/version" "/opt/audit-agent/audit-agent missing"; fi

if auditctl status >/tmp/audit-agent-test-status.json 2>/tmp/audit-agent-test-status.err; then
  record PASS "Status command" "database reachable"
else record FAIL "Status command" "$(tr '\n' ' ' </tmp/audit-agent-test-status.err)"; fi

if systemctl is-enabled audit-agent.timer >/dev/null 2>&1; then record PASS "systemd timer enabled"; else record FAIL "systemd timer enabled"; fi
if systemctl is-active audit-agent.timer >/dev/null 2>&1; then record PASS "systemd timer active"; else record FAIL "systemd timer active"; fi
if run_scan; then record PASS "Manual scan" "$(tail -1 /tmp/audit-agent-test-scan.log)"; else record FAIL "Manual scan" "$(tr '\n' ' ' </tmp/audit-agent-test-scan.log)"; fi

# Scan concurrency hardening. Hold the same kernel flock as the agent and verify
# a second scan exits safely without reading/diffing stale state.
if command -v flock >/dev/null 2>&1 && id audit-agent >/dev/null 2>&1; then
  runuser -u audit-agent -- sh -c 'exec 9>/var/lib/audit-agent/state.db.scan.lock; flock -x 9; sleep 3' & LOCK_HOLDER_PID=$!
  sleep 1
  LOCK_OUT="$(auditctl scan 2>&1 || true)"
  wait "$LOCK_HOLDER_PID" 2>/dev/null || true
  if printf '%s' "$LOCK_OUT" | grep -F 'Scan skipped: another scan is already running' >/dev/null; then
    record PASS "Concurrent scan lock" "second scan skipped while kernel flock held"
  else
    record FAIL "Concurrent scan lock" "unexpected output: $LOCK_OUT"
  fi
else
  record SKIP "Concurrent scan lock" "flock or audit-agent user unavailable"
fi

if grep -Eq '^AUDIT_AGENT_SERVICE_EXCLUDE=.*(user@\*\.service).*(packagekit\.service).*(modprobe@\*\.service)' /etc/audit-agent/environment 2>/dev/null; then
  record PASS "Service noise filter" "default transient-service exclusions configured"
else
  record FAIL "Service noise filter" "AUDIT_AGENT_SERVICE_EXCLUDE defaults missing"
fi

# Persistent state / file collector bootstrap checks
if [ -s /var/lib/audit-agent/state.db ]; then record PASS "SQLite state DB" "$(du -h /var/lib/audit-agent/state.db | awk '{print $1}')"; else record FAIL "SQLite state DB" "missing/empty"; fi
if grep -q '"watched_files"' /tmp/audit-agent-test-status.json 2>/dev/null; then
  WF="$(grep '"watched_files"' /tmp/audit-agent-test-status.json | tr -cd '0-9')"
  [ "${WF:-0}" -gt 0 ] && record PASS "File collector baseline" "$WF watched files" || record WARN "File collector baseline" "0 watched files"
else record SKIP "File collector baseline" "metric unavailable"; fi
if grep -q '"services"' /tmp/audit-agent-test-status.json 2>/dev/null; then
  SC="$(grep '"services"' /tmp/audit-agent-test-status.json | head -1 | tr -cd '0-9')"; [ "${SC:-0}" -gt 0 ] && record PASS "Service collector baseline" "$SC services" || record WARN "Service collector baseline" "0 services"
else record SKIP "Service collector baseline" "metric unavailable"; fi
if grep -q '"packages"' /tmp/audit-agent-test-status.json 2>/dev/null; then
  PC="$(grep '"packages"' /tmp/audit-agent-test-status.json | head -1 | tr -cd '0-9')"; [ "${PC:-0}" -gt 0 ] && record PASS "Package collector baseline" "$PC packages" || record WARN "Package collector baseline" "0 packages"
else record SKIP "Package collector baseline" "metric unavailable"; fi
if grep -q '"firewall"' /tmp/audit-agent-test-status.json 2>/dev/null; then
  FB="$(grep -A5 '"firewall"' /tmp/audit-agent-test-status.json | grep '"backend"' | head -1 | sed -E 's/.*"backend": "([^"]+)".*/\1/')"; record PASS "Firewall collector baseline" "backend=${FB:-unknown}"
else record SKIP "Firewall collector baseline" "metric unavailable"; fi

# Network event detector -- loopback only.
if command -v python3 >/dev/null 2>&1; then
  # Ensure the chosen port is not already in use.
  if ss -ltn 2>/dev/null | grep -E "[:.]${TEST_PORT}[[:space:]]" >/dev/null; then
    record SKIP "PORT_OPENED/CLOSED" "tcp/$TEST_PORT already in use"
  else
    run_scan >/dev/null 2>&1 || true
    nohup python3 -m http.server "$TEST_PORT" --bind 127.0.0.1 >/tmp/audit-agent-test-http.log 2>&1 & HTTP_PID=$!
    sleep 1
    if run_scan && has_event "PORT_OPENED" ":$TEST_PORT"; then record PASS "PORT_OPENED" "127.0.0.1:$TEST_PORT"; else record FAIL "PORT_OPENED" "event not found"; fi
    kill "$HTTP_PID" >/dev/null 2>&1 || true; wait "$HTTP_PID" 2>/dev/null || true; HTTP_PID=""
PROBE_FILE="/var/lib/audit-agent/.audit-agent-probe"
KEY_BASE="/tmp/audit-agent-test-key-$$"
POLICY_FILE="/etc/audit-agent/policy.yaml"
POLICY_BACKUP="/tmp/audit-agent-policy-backup-$$.yaml"
TEST_SERVICE="audit-agent-test-$$.service"
TEST_SERVICE_FILE="/run/systemd/system/$TEST_SERVICE"
    sleep 1
    if run_scan && has_event "PORT_CLOSED" ":$TEST_PORT"; then record PASS "PORT_CLOSED" "127.0.0.1:$TEST_PORT"; else record FAIL "PORT_CLOSED" "event not found"; fi
  fi
else record SKIP "PORT_OPENED/CLOSED" "python3 not installed"; fi

# Reversible identity/privilege tests.
if [ "$PROFILE" = "extended" ] || [ "$PROFILE" = "sensitive" ]; then
  if id "$TMP_USER" >/dev/null 2>&1; then record FAIL "Temporary test user" "$TMP_USER already exists"; else
    run_scan >/dev/null 2>&1 || true
    if useradd -m -s /bin/bash "$TMP_USER" && run_scan && has_event "USER_CREATED" "$TMP_USER"; then record PASS "USER_CREATED" "$TMP_USER"; else record FAIL "USER_CREATED" "$TMP_USER"; fi

    if usermod -s /bin/sh "$TMP_USER" && run_scan && has_event "SHELL_CHANGED" "$TMP_USER"; then record PASS "SHELL_CHANGED" "$TMP_USER"; else record FAIL "SHELL_CHANGED" "$TMP_USER"; fi
    NEW_UID=$((30000 + ($$ % 20000))); while getent passwd "$NEW_UID" >/dev/null 2>&1; do NEW_UID=$((NEW_UID+1)); done
    if usermod -u "$NEW_UID" "$TMP_USER" && run_scan && has_event "UID_CHANGED" "$TMP_USER"; then record PASS "UID_CHANGED" "$TMP_USER -> $NEW_UID"; else record FAIL "UID_CHANGED" "$TMP_USER"; fi

    if usermod -aG sudo "$TMP_USER" && run_scan && has_event "SUDO_GRANTED" "$TMP_USER"; then record PASS "SUDO_GRANTED" "$TMP_USER"; else record FAIL "SUDO_GRANTED" "$TMP_USER"; fi

    # Semantic authorized_keys test. The temporary key file is deliberately made
    # readable by the audit-agent group; no existing user's SSH access is touched.
    if command -v ssh-keygen >/dev/null 2>&1 && getent group audit-agent >/dev/null 2>&1; then
      HOME_DIR="$(getent passwd "$TMP_USER" | cut -d: -f6)"
      # This is a disposable test account. Give the audit-agent group traverse
      # permission only on this temporary home so the unprivileged collector can
      # read the temporary authorized_keys file. Real user homes are untouched.
      chown "$TMP_USER":audit-agent "$HOME_DIR"
      chmod 0750 "$HOME_DIR"
      install -d -o "$TMP_USER" -g audit-agent -m 0750 "$HOME_DIR/.ssh"
      install -o "$TMP_USER" -g audit-agent -m 0640 /dev/null "$HOME_DIR/.ssh/authorized_keys"
      run_scan >/dev/null 2>&1 || true
      if ssh-keygen -q -t ed25519 -N '' -f "$KEY_BASE" >/dev/null 2>&1; then
        cat "$KEY_BASE.pub" > "$HOME_DIR/.ssh/authorized_keys"
        chown "$TMP_USER":audit-agent "$HOME_DIR/.ssh/authorized_keys"; chmod 0640 "$HOME_DIR/.ssh/authorized_keys"
        if run_scan && has_event "SSH_KEY_ADDED" "$TMP_USER"; then record PASS "SSH_KEY_ADDED" "$TMP_USER"; else record FAIL "SSH_KEY_ADDED" "$TMP_USER"; fi
        : > "$HOME_DIR/.ssh/authorized_keys"; chown "$TMP_USER":audit-agent "$HOME_DIR/.ssh/authorized_keys"
        if run_scan && has_event "SSH_KEY_REMOVED" "$TMP_USER"; then record PASS "SSH_KEY_REMOVED" "$TMP_USER"; else record FAIL "SSH_KEY_REMOVED" "$TMP_USER"; fi
      else record SKIP "SSH authorized_keys" "ssh-keygen failed"; fi
    else record SKIP "SSH authorized_keys" "ssh-keygen or audit-agent group unavailable"; fi

    # v0.9 deterministic correlation: the temporary account has now been
    # created, granted sudo, and given an SSH key inside the correlation window.
    if auditctl incidents 2>/dev/null | grep -F "privileged_ssh_access_created" | grep -F "$TMP_USER" >/dev/null 2>&1 \
       && has_event "INCIDENT_CREATED" "privileged_ssh_access_created:$TMP_USER"; then
      record PASS "Correlation engine" "$TMP_USER -> privileged_ssh_access_created"
    else
      record FAIL "Correlation engine" "expected privileged SSH access incident not found"
    fi

    if gpasswd -d "$TMP_USER" sudo >/dev/null 2>&1 && run_scan && has_event "SUDO_REMOVED" "$TMP_USER"; then record PASS "SUDO_REMOVED" "$TMP_USER"; else record FAIL "SUDO_REMOVED" "$TMP_USER"; fi

    if userdel -r "$TMP_USER" >/dev/null 2>&1 || userdel "$TMP_USER" >/dev/null 2>&1; then
      if run_scan && has_event "USER_REMOVED" "$TMP_USER"; then record PASS "USER_REMOVED" "$TMP_USER"; else record FAIL "USER_REMOVED" "$TMP_USER"; fi
    else record FAIL "USER_REMOVED" "could not delete $TMP_USER"; fi
  fi
else
  record SKIP "USER_CREATED/REMOVED" "run --profile extended"
  record SKIP "SUDO_GRANTED/REMOVED" "run --profile extended"
fi

# File detector tests use only the agent-owned acceptance probe configured by
# the installer. Critical files under /etc are never mutated by this harness.
rm -f "$PROBE_FILE" >/dev/null 2>&1 || true
run_scan >/dev/null 2>&1 || true
printf 'initial\n' > "$PROBE_FILE"; chown audit-agent:audit-agent "$PROBE_FILE"; chmod 0640 "$PROBE_FILE"
if run_scan && has_event "FILE_CREATED" "$PROBE_FILE"; then record PASS "FILE_CREATED" "$PROBE_FILE"; else record FAIL "FILE_CREATED" "$PROBE_FILE"; fi
printf 'changed\n' >> "$PROBE_FILE"
if run_scan && has_event "FILE_HASH_CHANGED" "$PROBE_FILE"; then record PASS "FILE_CHANGED detector" "hash change on acceptance probe"; else record FAIL "FILE_CHANGED detector" "FILE_HASH_CHANGED not found"; fi
chmod 0600 "$PROBE_FILE"
if run_scan && has_event "FILE_PERMISSION_CHANGED" "$PROBE_FILE"; then record PASS "FILE_PERMISSION_CHANGED" "0640 -> 0600"; else record FAIL "FILE_PERMISSION_CHANGED" "event not found"; fi
chmod 0640 "$PROBE_FILE"; chown root:audit-agent "$PROBE_FILE"
if run_scan && has_event "FILE_OWNER_CHANGED" "$PROBE_FILE"; then record PASS "FILE_OWNER_CHANGED" "audit-agent -> root"; else record FAIL "FILE_OWNER_CHANGED" "event not found"; fi
rm -f "$PROBE_FILE"
if run_scan && has_event "FILE_DELETED" "$PROBE_FILE"; then record PASS "FILE_DELETED" "$PROBE_FILE"; else record FAIL "FILE_DELETED" "$PROBE_FILE"; fi

# SSH config is read-only in automated tests. We validate that effective/raw
# semantics were collected; changing sshd_config remains intentionally out of band.
if auditctl status >/tmp/audit-agent-test-status-ssh.json 2>/dev/null \
  && grep -Eq '"permit_root_login"[[:space:]]*:[[:space:]]*"[^"]+"' /tmp/audit-agent-test-status-ssh.json \
  && grep -Eq '"password_authentication"[[:space:]]*:[[:space:]]*"[^"]+"' /tmp/audit-agent-test-status-ssh.json; then
  SSH_SOURCE="$(grep '"source"' /tmp/audit-agent-test-status-ssh.json | head -1 | sed 's/^[[:space:]]*//')"
  SSH_PRL="$(grep '"permit_root_login"' /tmp/audit-agent-test-status-ssh.json | head -1 | sed -E 's/.*: "([^"]+)".*/\1/')"
  SSH_PA="$(grep '"password_authentication"' /tmp/audit-agent-test-status-ssh.json | head -1 | sed -E 's/.*: "([^"]+)".*/\1/')"
  record PASS "SSH config semantics" "PermitRootLogin=$SSH_PRL PasswordAuthentication=$SSH_PA; $SSH_SOURCE"
else record FAIL "SSH config semantics" "effective SSH semantic values unavailable"; fi
if [ "$PROFILE" = "safe" ]; then record SKIP "SSH authorized_keys" "run --profile extended"; fi

# Planned acceptance catalogue. These become executable tests as features land.
# Runtime-only systemd service test. The unit lives in /run and is always removed.
if [ "$PROFILE" = "extended" ] || [ "$PROFILE" = "sensitive" ]; then
  cat > "$TEST_SERVICE_FILE" <<UNIT
[Unit]
Description=Audit Agent acceptance transient service
[Service]
Type=simple
ExecStart=/usr/bin/sleep 300
UNIT
  systemctl daemon-reload
  run_scan >/dev/null 2>&1 || true
  if has_event "SERVICE_NEW" "$TEST_SERVICE"; then record PASS "SERVICE_NEW" "$TEST_SERVICE"; else record FAIL "SERVICE_NEW" "$TEST_SERVICE"; fi
  systemctl start "$TEST_SERVICE"
  if run_scan && has_event "SERVICE_STARTED" "$TEST_SERVICE"; then record PASS "SERVICE_STARTED" "$TEST_SERVICE"; else record FAIL "SERVICE_STARTED" "$TEST_SERVICE"; fi
  systemctl stop "$TEST_SERVICE"
  if run_scan && has_event "SERVICE_STOPPED" "$TEST_SERVICE"; then record PASS "SERVICE_STOPPED" "$TEST_SERVICE"; else record FAIL "SERVICE_STOPPED" "$TEST_SERVICE"; fi
  rm -f "$TEST_SERVICE_FILE"; systemctl daemon-reload
  run_scan >/dev/null 2>&1 || true
else record SKIP "Service changes" "run --profile extended"; fi
record SKIP "Firewall mutation" "collector implemented; mutation disabled outside future sensitive test"
record SKIP "Package mutation" "collector implemented; package install/remove disabled in automatic tests"
# Policy Engine: preserve the user's policy, allow the current TCP state, then
# open one loopback listener that is intentionally not allowed. Closing it must
# produce POLICY_RESTORED. No firewall or SSH setting is changed.
if [ -f "$POLICY_FILE" ] && command -v python3 >/dev/null 2>&1; then
  cp -f "$POLICY_FILE" "$POLICY_BACKUP"
  {
    echo 'version: 1'
    echo 'enabled: true'
    echo 'ports:'
    echo '  allowed:'
    echo '    tcp:'
    ss -ltnH 2>/dev/null | awk '{print $4}' | sed -E 's/.*:([0-9]+)$/\1/' | grep -E '^[0-9]+$' | sort -nu | while read -r p; do
      [ "$p" = "$TEST_PORT" ] || echo "      - $p"
    done
  } > "$POLICY_FILE"
  chown root:audit-agent "$POLICY_FILE"; chmod 0640 "$POLICY_FILE"
  auditctl scan >/dev/null 2>&1 || true
  if ss -ltn 2>/dev/null | grep -E "[:.]${TEST_PORT}[[:space:]]" >/dev/null; then
    record SKIP "Policy engine" "test port already in use"
  else
    nohup python3 -m http.server "$TEST_PORT" --bind 127.0.0.1 >/tmp/audit-agent-policy-http.log 2>&1 & HTTP_PID=$!
    sleep 1
    if run_scan && grep -F "POLICY_VIOLATION" /tmp/audit-agent-test-scan.log | grep -F "network.allowed_ports:tcp/$TEST_PORT" >/dev/null 2>&1; then
      POLICY_OPEN_OK=true
    else POLICY_OPEN_OK=false; fi
    kill "$HTTP_PID" >/dev/null 2>&1 || true; wait "$HTTP_PID" 2>/dev/null || true; HTTP_PID=""; sleep 1
    if run_scan && grep -F "POLICY_RESTORED" /tmp/audit-agent-test-scan.log | grep -F "network.allowed_ports:tcp/$TEST_PORT" >/dev/null 2>&1; then
      POLICY_RESTORE_OK=true
    else POLICY_RESTORE_OK=false; fi
    if [ "$POLICY_OPEN_OK" = true ] && [ "$POLICY_RESTORE_OK" = true ]; then record PASS "Policy engine" "unauthorized tcp/$TEST_PORT -> violation -> restored"; else record FAIL "Policy engine" "violation/restoration event missing"; fi
  fi
  cp -f "$POLICY_BACKUP" "$POLICY_FILE"; chown root:audit-agent "$POLICY_FILE"; chmod 0640 "$POLICY_FILE"; rm -f "$POLICY_BACKUP"; auditctl scan >/dev/null 2>&1 || true
else record SKIP "Policy engine" "policy file or python3 unavailable"; fi
# Persistent queue. When MQTT is enabled the publisher may drain events before
# the test can inspect them, so we deliberately stop only the publisher service,
# create a loopback-only event, and verify it survives in SQLite. The scanner
# and monitored system continue normally.
MQTT_ENABLED=false
MQTT_URL=""
if [ -r /etc/audit-agent/environment ]; then
  # shellcheck disable=SC1091
  set -a; . /etc/audit-agent/environment; set +a
  MQTT_ENABLED="${AUDIT_AGENT_MQTT_ENABLED:-false}"
  MQTT_URL="${AUDIT_AGENT_MQTT_URL:-}"
fi
QUEUE_TEST_PORT=$((TEST_PORT + 2))
QUEUE_HTTP_PID=""
if [ "$MQTT_ENABLED" = "true" ]; then
  systemctl stop audit-agent-publisher.service >/dev/null 2>&1 || true
  if command -v python3 >/dev/null 2>&1 && ! ss -ltn 2>/dev/null | grep -E "[:.]${QUEUE_TEST_PORT}[[:space:]]" >/dev/null; then
    nohup python3 -m http.server "$QUEUE_TEST_PORT" --bind 127.0.0.1 >/tmp/audit-agent-queue-http.log 2>&1 & QUEUE_HTTP_PID=$!
    sleep 1
    run_scan >/dev/null 2>&1 || true
  fi
fi
if auditctl queue status >/tmp/audit-agent-test-queue.json 2>/tmp/audit-agent-test-queue.err; then
  QP="$(grep '"pending"' /tmp/audit-agent-test-queue.json | head -1 | tr -cd '0-9')"
  QR="$(grep '"ready"' /tmp/audit-agent-test-queue.json | head -1 | tr -cd '0-9')"
  if [ "${QP:-0}" -gt 0 ] && auditctl queue list 2>/dev/null | grep -E "PORT_OPENED|USER_CREATED|SERVICE_" >/dev/null; then
    record PASS "Persistent publish queue" "pending=$QP ready=${QR:-0}; persisted across CLI reopen"
  else
    record FAIL "Persistent publish queue" "queue empty or expected generated event absent (pending=${QP:-0} ready=${QR:-0})"
  fi
else
  record FAIL "Persistent publish queue" "$(tr '\n' ' ' </tmp/audit-agent-test-queue.err)"
fi

# MQTT delivery acceptance test. It is intentionally conditional: no broker is
# installed or contacted unless the operator explicitly configured MQTT during
# deployment. The queued loopback event above must disappear only after QoS1
# publish receives its broker acknowledgement.
if [ "$MQTT_ENABLED" = "true" ] && [ -n "$MQTT_URL" ]; then
  if systemctl start audit-agent-publisher.service >/dev/null 2>&1; then
    MQTT_DRAINED=false
    i=0
    while [ "$i" -lt 20 ]; do
      if ! auditctl queue list 2>/dev/null | grep -F "tcp:127.0.0.1:$QUEUE_TEST_PORT" >/dev/null; then MQTT_DRAINED=true; break; fi
      sleep 1; i=$((i+1))
    done
    if auditctl status >/tmp/audit-agent-test-mqtt-status.json 2>/dev/null \
       && grep -Eq '"state"[[:space:]]*:[[:space:]]*"online"' /tmp/audit-agent-test-mqtt-status.json \
       && [ "$MQTT_DRAINED" = true ]; then
      record PASS "MQTT delivery" "MQTT v5 QoS1 ACK drained queued tcp/$QUEUE_TEST_PORT via $MQTT_URL"
    else
      ERR="$(journalctl -u audit-agent-publisher.service --no-pager -n 5 2>/dev/null | tr '\n' ' ' | tail -c 500)"
      record FAIL "MQTT delivery" "publisher not online or queued event not ACKed; $ERR"
    fi
  else
    record FAIL "MQTT delivery" "audit-agent-publisher.service could not start"
  fi
else
  record SKIP "MQTT delivery" "configure -MqttUrl to run MQTT v5/QoS1 delivery test"
fi
if [ -n "$QUEUE_HTTP_PID" ]; then kill "$QUEUE_HTTP_PID" >/dev/null 2>&1 || true; wait "$QUEUE_HTTP_PID" 2>/dev/null || true; fi

record SKIP "Remote MQTT commands" "TODO: signed/expiring predefined commands"
record SKIP "Archive compression" "TODO: JSONL -> zstd"
record SKIP "Archive encryption" "TODO: AES-256-GCM after compression"
record SKIP "Central Hub/API" "TODO: ingestion/API/incidents"
record SKIP "Notifications" "TODO: email/MQTT/digest"
record SKIP "Signed update/rollback" "TODO: release signature + automatic rollback"

printf '\n=== Summary ===\n'
printf 'PASS: %d   FAIL: %d   WARN: %d   SKIP/TODO: %d\n' "$PASS" "$FAIL" "$WARN" "$SKIP"

if [ -n "$REPORT_FILE" ]; then
  umask 077
  {
    printf '{\n'
    printf '  "host": "%s",\n' "$(hostname -f 2>/dev/null || hostname | sed 's/"/\\"/g')"
    printf '  "timestamp": "%s",\n' "$(date -u +%FT%TZ)"
    printf '  "profile": "%s",\n' "$PROFILE"
    printf '  "summary": {"pass": %d, "fail": %d, "warn": %d, "skip": %d},\n' "$PASS" "$FAIL" "$WARN" "$SKIP"
    printf '  "tests": [\n'
    for i in "${!NAMES[@]}"; do
      n="${NAMES[$i]//\\/\\\\}"; n="${n//\"/\\\"}"
      s="${STATES[$i]}"
      d="${DETAILS[$i]//\\/\\\\}"; d="${d//\"/\\\"}"; d="${d//$'\n'/ }"
      [ "$i" -gt 0 ] && printf ',\n'
      printf '    {"name":"%s","state":"%s","detail":"%s"}' "$n" "$s" "$d"
    done
    printf '\n  ]\n}\n'
  } > "$REPORT_FILE"
  printf 'JSON report: %s\n' "$REPORT_FILE"
fi

if [ "$FAIL" -gt 0 ]; then exit 1; fi
exit 0

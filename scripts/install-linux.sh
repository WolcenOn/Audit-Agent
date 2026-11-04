#!/usr/bin/env bash
set -euo pipefail

AGENT_VERSION="${VERSION:-dev}"
AGENT_ID="${AGENT_ID:-$(hostname)}"
STAGING_DIR="${STAGING_DIR:-/tmp/audit-agent-deploy}"
INSTALL_DIR="${INSTALL_DIR:-/opt/audit-agent}"
CONFIG_DIR="${CONFIG_DIR:-/etc/audit-agent}"
DATA_DIR="${DATA_DIR:-/var/lib/audit-agent}"
SERVICE_USER="${SERVICE_USER:-audit-agent}"
SCAN_INTERVAL="${SCAN_INTERVAL:-5min}"
CREATE_BASELINE="${CREATE_BASELINE:-true}"
MQTT_ENABLED="${MQTT_ENABLED:-false}"
MQTT_URL="${MQTT_URL:-}"
MQTT_TOPIC_PREFIX="${MQTT_TOPIC_PREFIX:-security}"
MQTT_CA="${MQTT_CA:-}"
MQTT_CERT="${MQTT_CERT:-}"
MQTT_KEY="${MQTT_KEY:-}"
SERVICE_EXCLUDE="${SERVICE_EXCLUDE:-user@*.service,user-runtime-dir@*.service,packagekit.service,modprobe@*.service}"
BINARY_NAME="audit-agent"

log(){ printf '[audit-agent-installer] %s\n' "$*"; }
fail(){ printf '[audit-agent-installer] ERROR: %s\n' "$*" >&2; exit 1; }

[ "$(id -u)" -eq 0 ] || fail "Run this script as root (sudo)."
[ -f /etc/os-release ] || fail "/etc/os-release not found."
. /etc/os-release
ARCH_RAW="$(uname -m)"
case "$ARCH_RAW" in
  x86_64|amd64) ARCH="amd64" ;;
  aarch64|arm64) ARCH="arm64" ;;
  *) fail "Unsupported architecture: $ARCH_RAW" ;;
esac

case "${ID:-unknown}" in
  ubuntu|debian|amzn|rhel|rocky|almalinux|centos|fedora) ;;
  *) log "Warning: distribution '${ID:-unknown}' is not explicitly tested; attempting generic systemd install." ;;
esac
command -v systemctl >/dev/null 2>&1 || fail "systemd/systemctl is required."
command -v runuser >/dev/null 2>&1 || fail "runuser is required (util-linux)."

SRC_BIN="$STAGING_DIR/audit-agent-linux-$ARCH"
[ -f "$SRC_BIN" ] || SRC_BIN="$STAGING_DIR/audit-agent"
[ -f "$SRC_BIN" ] || fail "Agent binary not found in $STAGING_DIR."

log "Detected OS=${PRETTY_NAME:-$ID} arch=$ARCH"
log "Installing audit-agent version $AGENT_VERSION"

if ! id "$SERVICE_USER" >/dev/null 2>&1; then
  NOLOGIN="$(command -v nologin || true)"
  [ -n "$NOLOGIN" ] || NOLOGIN=/bin/false
  useradd --system --home "$DATA_DIR" --shell "$NOLOGIN" "$SERVICE_USER"
fi

# v1.7 authentication telemetry: grant the unprivileged scanner read-only
# access to the system journal when the standard group is available.
if getent group systemd-journal >/dev/null 2>&1; then
  usermod -a -G systemd-journal "$SERVICE_USER"
fi

install -d -m 0755 "$INSTALL_DIR"
install -d -m 0755 "$CONFIG_DIR"
install -d -o "$SERVICE_USER" -g "$SERVICE_USER" -m 0750 "$DATA_DIR"

POLICY_FILE="$CONFIG_DIR/policy.yaml"
if [ ! -f "$POLICY_FILE" ]; then
cat > "$POLICY_FILE" <<'POLICYEOF'
version: 1
enabled: false

# Enable and customize when ready. Example:
# ports:
#   allowed:
#     tcp:
#       - 22
#       - 80
#       - 443
# sudo:
#   allowed_users:
#     - ubuntu
# ssh:
#   permit_root_login:
#     allowed:
#       - no
#       - prohibit-password
#   password_authentication:
#     allowed:
#       - no
POLICYEOF
chmod 0640 "$POLICY_FILE"
chown root:"$SERVICE_USER" "$POLICY_FILE"
fi

if [ -x "$INSTALL_DIR/$BINARY_NAME" ]; then
  cp -a "$INSTALL_DIR/$BINARY_NAME" "$INSTALL_DIR/$BINARY_NAME.previous"
fi
install -m 0755 "$SRC_BIN" "$INSTALL_DIR/$BINARY_NAME.new"
mv -f "$INSTALL_DIR/$BINARY_NAME.new" "$INSTALL_DIR/$BINARY_NAME"

# Preserve an enrolled stable identity across upgrades/redeployments. Once an
# agent has AUDIT_AGENT_TOKEN, AGENT_ID from deployment parameters is only a
# legacy/display bootstrap value and must not replace the enrolled UUID.
AGENT_TOKEN=""
EXISTING_MQTT_USERNAME=""
EXISTING_MQTT_PASSWORD=""
if [ -f "$CONFIG_DIR/environment" ]; then
  EXISTING_TOKEN="$(sed -n 's/^AUDIT_AGENT_TOKEN=//p' "$CONFIG_DIR/environment" | head -n1)"
  EXISTING_ID="$(sed -n 's/^AUDIT_AGENT_ID=//p' "$CONFIG_DIR/environment" | head -n1)"
  EXISTING_MQTT_ENABLED="$(sed -n 's/^AUDIT_AGENT_MQTT_ENABLED=//p' "$CONFIG_DIR/environment" | head -n1 || true)"
  EXISTING_MQTT_URL="$(sed -n 's/^AUDIT_AGENT_MQTT_URL=//p' "$CONFIG_DIR/environment" | head -n1 || true)"
  EXISTING_MQTT_USERNAME="$(sed -n 's/^AUDIT_AGENT_MQTT_USERNAME=//p' "$CONFIG_DIR/environment" | head -n1 || true)"
  EXISTING_MQTT_PASSWORD="$(sed -n 's/^AUDIT_AGENT_MQTT_PASSWORD=//p' "$CONFIG_DIR/environment" | head -n1 || true)"
  EXISTING_MQTT_TOPIC_PREFIX="$(sed -n 's/^AUDIT_AGENT_MQTT_TOPIC_PREFIX=//p' "$CONFIG_DIR/environment" | head -n1 || true)"
  EXISTING_MQTT_CA="$(sed -n 's/^AUDIT_AGENT_MQTT_CA=//p' "$CONFIG_DIR/environment" | head -n1 || true)"
  EXISTING_MQTT_CERT="$(sed -n 's/^AUDIT_AGENT_MQTT_CERT=//p' "$CONFIG_DIR/environment" | head -n1 || true)"
  EXISTING_MQTT_KEY="$(sed -n 's/^AUDIT_AGENT_MQTT_KEY=//p' "$CONFIG_DIR/environment" | head -n1 || true)"
  if [ -n "$EXISTING_TOKEN" ] && [ -n "$EXISTING_ID" ]; then
    AGENT_TOKEN="$EXISTING_TOKEN"
    AGENT_ID="$EXISTING_ID"
    log "Preserving enrolled agent identity $AGENT_ID"
  fi
  # An ordinary upgrade does not need the operator to repeat remote MQTT/mTLS
  # parameters. Preserve the working transport unless an explicit MQTT URL was supplied.
  if [ -z "$MQTT_URL" ] && [ -n "$EXISTING_MQTT_URL" ]; then
    MQTT_ENABLED="${EXISTING_MQTT_ENABLED:-true}"
    MQTT_URL="$EXISTING_MQTT_URL"
    [ -n "$EXISTING_MQTT_TOPIC_PREFIX" ] && MQTT_TOPIC_PREFIX="$EXISTING_MQTT_TOPIC_PREFIX"
    MQTT_CA="$EXISTING_MQTT_CA"
    MQTT_CERT="$EXISTING_MQTT_CERT"
    MQTT_KEY="$EXISTING_MQTT_KEY"
    log "Preserving existing MQTT transport $MQTT_URL"
  fi
fi

cat > "$CONFIG_DIR/environment" <<ENVEOF
AUDIT_AGENT_DB=$DATA_DIR/state.db
AUDIT_AGENT_ID=$AGENT_ID
AUDIT_AGENT_TOKEN=$AGENT_TOKEN
AUDIT_AGENT_EXTRA_WATCH=$DATA_DIR/.audit-agent-probe
AUDIT_AGENT_POLICY=$POLICY_FILE
AUDIT_AGENT_MQTT_ENABLED=$MQTT_ENABLED
AUDIT_AGENT_MQTT_URL=$MQTT_URL
AUDIT_AGENT_MQTT_USERNAME=$EXISTING_MQTT_USERNAME
AUDIT_AGENT_MQTT_PASSWORD=$EXISTING_MQTT_PASSWORD
AUDIT_AGENT_MQTT_TOPIC_PREFIX=$MQTT_TOPIC_PREFIX
AUDIT_AGENT_MQTT_CA=$MQTT_CA
AUDIT_AGENT_MQTT_CERT=$MQTT_CERT
AUDIT_AGENT_MQTT_KEY=$MQTT_KEY
AUDIT_AGENT_MQTT_BATCH=50
AUDIT_AGENT_SERVICE_EXCLUDE=$SERVICE_EXCLUDE
ENVEOF
chmod 0640 "$CONFIG_DIR/environment"
chown root:"$SERVICE_USER" "$CONFIG_DIR/environment"

cat > /usr/local/bin/auditctl <<WRAPEOF
#!/bin/sh
set -eu
if [ "\$(id -u)" -ne 0 ]; then
  echo "auditctl requires root; run: sudo auditctl \$*" >&2
  exit 1
fi
# Keep the CLI and systemd execution paths identical. The environment file is
# root-owned and is the canonical source for DB, agent identity and watch paths.
set -a
. "$CONFIG_DIR/environment"
set +a
exec runuser -u "$SERVICE_USER" -- env \
  AUDIT_AGENT_DB="\$AUDIT_AGENT_DB" \
  AUDIT_AGENT_ID="\$AUDIT_AGENT_ID" \
  AUDIT_AGENT_EXTRA_WATCH="\${AUDIT_AGENT_EXTRA_WATCH:-}" \
  AUDIT_AGENT_POLICY="\${AUDIT_AGENT_POLICY:-}" \
  "$INSTALL_DIR/$BINARY_NAME" "\$@"
WRAPEOF
chmod 0755 /usr/local/bin/auditctl

cat > /etc/systemd/system/audit-agent.service <<UNITEOF
[Unit]
Description=Audit Agent security state scan
After=local-fs.target

[Service]
Type=oneshot
User=$SERVICE_USER
Group=$SERVICE_USER
EnvironmentFile=$CONFIG_DIR/environment
WorkingDirectory=$DATA_DIR
ExecStart=$INSTALL_DIR/$BINARY_NAME scan
NoNewPrivileges=true
PrivateTmp=true
ProtectHome=read-only
ProtectSystem=strict
ReadWritePaths=$DATA_DIR

[Install]
WantedBy=multi-user.target
UNITEOF

cat > /etc/systemd/system/audit-agent-publisher.service <<UNITEOF
[Unit]
Description=Audit Agent MQTT publisher
Wants=network-online.target
After=network-online.target local-fs.target

[Service]
Type=simple
User=$SERVICE_USER
Group=$SERVICE_USER
EnvironmentFile=$CONFIG_DIR/environment
WorkingDirectory=$DATA_DIR
ExecStart=$INSTALL_DIR/$BINARY_NAME mqtt run
Restart=on-failure
RestartSec=5s
NoNewPrivileges=true
PrivateTmp=true
ProtectHome=read-only
ProtectSystem=strict
ReadWritePaths=$DATA_DIR

[Install]
WantedBy=multi-user.target
UNITEOF

cat > /etc/systemd/system/audit-agent.timer <<UNITEOF
[Unit]
Description=Run Audit Agent periodically

[Timer]
OnBootSec=2min
OnUnitActiveSec=$SCAN_INTERVAL
Persistent=true
Unit=audit-agent.service

[Install]
WantedBy=timers.target
UNITEOF

systemctl daemon-reload

if [ "$CREATE_BASELINE" = "true" ] && [ ! -f "$DATA_DIR/state.db" ]; then
  log "Creating first baseline..."
  runuser -u "$SERVICE_USER" -- env AUDIT_AGENT_DB="$DATA_DIR/state.db" AUDIT_AGENT_ID="$AGENT_ID" "$INSTALL_DIR/$BINARY_NAME" baseline create
fi

systemctl enable --now audit-agent.timer >/dev/null
if [ "$MQTT_ENABLED" = "true" ]; then
  [ -n "$MQTT_URL" ] || fail "MQTT_ENABLED=true requires MQTT_URL"
  systemctl enable --now audit-agent-publisher.service >/dev/null
else
  systemctl disable --now audit-agent-publisher.service >/dev/null 2>&1 || true
fi
# Run once immediately. On upgrades, new collectors bootstrap silently on their
# first scan instead of reporting every existing object as newly created.
systemctl start audit-agent.service

log "Running validation..."
runuser -u "$SERVICE_USER" -- env AUDIT_AGENT_DB="$DATA_DIR/state.db" AUDIT_AGENT_ID="$AGENT_ID" "$INSTALL_DIR/$BINARY_NAME" version
runuser -u "$SERVICE_USER" -- env AUDIT_AGENT_DB="$DATA_DIR/state.db" AUDIT_AGENT_ID="$AGENT_ID" "$INSTALL_DIR/$BINARY_NAME" status
systemctl --no-pager --full status audit-agent.timer | sed -n '1,12p' || true
if [ "$MQTT_ENABLED" = "true" ]; then
  systemctl --no-pager --full status audit-agent-publisher.service | sed -n '1,12p' || true
fi
log "CLI: sudo auditctl status | sudo auditctl changes | sudo auditctl scan | sudo auditctl queue status | sudo auditctl incidents"
log "Installation complete."

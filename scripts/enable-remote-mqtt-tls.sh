#!/usr/bin/env bash
set -euo pipefail
[ "$(id -u)" -eq 0 ] || { echo "run as root" >&2; exit 1; }
BROKER_HOST="${1:-}"
[ -n "$BROKER_HOST" ] || { echo "usage: $0 <stable-broker-host>" >&2; exit 2; }
command -v openssl >/dev/null 2>&1 || { echo "openssl is required" >&2; exit 1; }
command -v mosquitto >/dev/null 2>&1 || { echo "mosquitto is required" >&2; exit 1; }

PASSWD_FILE=/etc/mosquitto/audit-agent.passwd
ACL_FILE=/etc/mosquitto/audit-agent.acl
CONF_FILE=/etc/mosquitto/conf.d/audit-agent-secure.conf
PKI_DIR=/etc/mosquitto/audit-pki
CA_KEY="$PKI_DIR/ca.key"
CA_CERT="$PKI_DIR/ca.crt"
SERVER_KEY="$PKI_DIR/broker.key"
SERVER_CSR="$PKI_DIR/broker.csr"
SERVER_CERT="$PKI_DIR/broker.crt"
EXTFILE="$PKI_DIR/broker.ext"

[ -s "$PASSWD_FILE" ] || { echo "Secure MQTT must be enabled first (missing $PASSWD_FILE)" >&2; exit 1; }
[ -s "$ACL_FILE" ] || { echo "Secure MQTT must be enabled first (missing $ACL_FILE)" >&2; exit 1; }
install -d -m 0750 -o root -g mosquitto "$PKI_DIR"

if [ ! -s "$CA_KEY" ] || [ ! -s "$CA_CERT" ]; then
  openssl genrsa -out "$CA_KEY" 4096 >/dev/null 2>&1
  openssl req -x509 -new -sha256 -days 3650 -key "$CA_KEY" \
    -subj "/CN=Audit Agent Private CA" -out "$CA_CERT" >/dev/null 2>&1
fi

openssl genrsa -out "$SERVER_KEY" 3072 >/dev/null 2>&1
openssl req -new -sha256 -key "$SERVER_KEY" -subj "/CN=$BROKER_HOST" -out "$SERVER_CSR" >/dev/null 2>&1
if [[ "$BROKER_HOST" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
  SAN="IP:$BROKER_HOST"
else
  SAN="DNS:$BROKER_HOST"
fi
cat >"$EXTFILE" <<EOF2
basicConstraints=CA:FALSE
keyUsage=digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth
subjectAltName=$SAN
EOF2
openssl x509 -req -sha256 -days 825 -in "$SERVER_CSR" -CA "$CA_CERT" -CAkey "$CA_KEY" \
  -CAcreateserial -extfile "$EXTFILE" -out "$SERVER_CERT" >/dev/null 2>&1

chown root:root "$CA_KEY" "$CA_CERT" "$SERVER_CERT" "$SERVER_CSR" "$EXTFILE" 2>/dev/null || true
chmod 0600 "$CA_KEY"
chmod 0644 "$CA_CERT" "$SERVER_CERT"
chown root:mosquitto "$SERVER_KEY"
chmod 0640 "$SERVER_KEY"

# Two deliberately different listeners:
# 1883 is loopback-only username/password for the local Hub.
# 8883 is network-facing mTLS. Client certificate CN becomes MQTT username.
cat >"$CONF_FILE" <<EOF2
per_listener_settings true

listener 1883 127.0.0.1
allow_anonymous false
password_file $PASSWD_FILE
acl_file $ACL_FILE

listener 8883 0.0.0.0
allow_anonymous false
cafile $CA_CERT
certfile $SERVER_CERT
keyfile $SERVER_KEY
require_certificate true
use_identity_as_username true
acl_file $ACL_FILE
tls_version tlsv1.2

persistence false
EOF2
chmod 0644 "$CONF_FILE"

systemctl restart mosquitto
sleep 2
systemctl is-active --quiet mosquitto
ss -ltn | grep -Eq '[:.]8883[[:space:]]' || { echo "Mosquitto is not listening on 8883" >&2; exit 1; }

echo "Remote MQTT mTLS enabled"
echo "broker_host=$BROKER_HOST"
echo "listener=0.0.0.0:8883"
echo "ca=$CA_CERT"
echo "ca_sha256=$(openssl x509 -in "$CA_CERT" -noout -fingerprint -sha256 | sed 's/^.*=//')"
echo "server_sha256=$(openssl x509 -in "$SERVER_CERT" -noout -fingerprint -sha256 | sed 's/^.*=//')"

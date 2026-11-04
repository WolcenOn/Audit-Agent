#!/usr/bin/env bash
set -euo pipefail
[ "$(id -u)" -eq 0 ] || { echo "run as root" >&2; exit 1; }
CSR="${1:-}"
OUT="${2:-}"
AGENT_ID="${3:-}"
[ -s "$CSR" ] && [ -n "$OUT" ] && [ -n "$AGENT_ID" ] || { echo "usage: $0 <csr> <cert-out> <agent-id>" >&2; exit 2; }
PKI_DIR=/etc/mosquitto/audit-pki
CA_KEY="$PKI_DIR/ca.key"
CA_CERT="$PKI_DIR/ca.crt"
[ -s "$CA_KEY" ] && [ -s "$CA_CERT" ] || { echo "remote MQTT TLS CA not initialized" >&2; exit 1; }
SUBJECT="$(openssl req -in "$CSR" -noout -subject -nameopt RFC2253)"
case "$SUBJECT" in
  *"CN=$AGENT_ID"*) ;;
  *) echo "CSR CN does not match agent_id: $SUBJECT" >&2; exit 1 ;;
esac
EXT="$(mktemp)"
trap 'rm -f "$EXT"' EXIT
cat >"$EXT" <<EOF2
basicConstraints=CA:FALSE
keyUsage=digitalSignature,keyEncipherment
extendedKeyUsage=clientAuth
subjectAltName=URI:audit-agent:$AGENT_ID
EOF2
openssl x509 -req -sha256 -days 365 -in "$CSR" -CA "$CA_CERT" -CAkey "$CA_KEY" \
  -CAcreateserial -extfile "$EXT" -out "$OUT" >/dev/null 2>&1
chmod 0644 "$OUT"
openssl verify -CAfile "$CA_CERT" "$OUT"

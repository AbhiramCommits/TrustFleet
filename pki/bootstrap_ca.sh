#!/usr/bin/env bash
# Create the TrustFleet offline root, online intermediate, and control-plane
# server certificate. Idempotent: existing material is never overwritten.
#
# The root key stays in pki/state/offline and is never mounted into the
# long-running control plane; only pki/state/online is.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CONF="${HERE}/openssl.cnf"
STATE_DIR="${1:-${TF_PKI_STATE:-${HERE}/state}}"
OFFLINE="${STATE_DIR}/offline"
ONLINE="${STATE_DIR}/online"

umask 077
mkdir -p "${OFFLINE}" "${ONLINE}"

new_key() {
  local path="$1" bits="$2"
  if [ ! -f "${path}" ]; then
    openssl genpkey -algorithm RSA -pkeyopt "rsa_keygen_bits:${bits}" -out "${path}"
    chmod 600 "${path}"
  fi
}

# --- Offline root (4096-bit, 10 years) -------------------------------------
new_key "${OFFLINE}/root.key" 4096
if [ ! -f "${OFFLINE}/root.crt" ]; then
  openssl req -x509 -new -sha256 -days 3650 \
    -key "${OFFLINE}/root.key" \
    -config "${CONF}" -extensions v3_root \
    -subj "/O=TrustFleet/CN=TrustFleet Offline Root CA" \
    -out "${OFFLINE}/root.crt"
  chmod 644 "${OFFLINE}/root.crt"
fi

# --- Online intermediate (4096-bit, 5 years, pathlen:0) --------------------
new_key "${ONLINE}/intermediate.key" 4096
if [ ! -f "${ONLINE}/intermediate.crt" ]; then
  openssl req -new -sha256 \
    -key "${ONLINE}/intermediate.key" \
    -subj "/O=TrustFleet/CN=TrustFleet Online Intermediate CA" \
    -out "${ONLINE}/intermediate.csr"
  openssl x509 -req -sha256 -days 1825 \
    -in "${ONLINE}/intermediate.csr" \
    -CA "${OFFLINE}/root.crt" -CAkey "${OFFLINE}/root.key" -CAcreateserial \
    -extfile "${CONF}" -extensions v3_intermediate \
    -out "${ONLINE}/intermediate.crt"
  chmod 644 "${ONLINE}/intermediate.crt"
fi

cat "${ONLINE}/intermediate.crt" "${OFFLINE}/root.crt" > "${ONLINE}/chain.pem"
cp "${OFFLINE}/root.crt" "${ONLINE}/root.crt"
chmod 644 "${ONLINE}/chain.pem" "${ONLINE}/root.crt"

# --- Control-plane TLS server certificate ----------------------------------
new_key "${ONLINE}/control-plane.key" 3072
if [ ! -f "${ONLINE}/control-plane.crt" ]; then
  openssl req -new -sha256 \
    -key "${ONLINE}/control-plane.key" \
    -subj "/O=TrustFleet/CN=control-plane" \
    -out "${ONLINE}/control-plane.csr"
  openssl x509 -req -sha256 -days 365 \
    -in "${ONLINE}/control-plane.csr" \
    -CA "${ONLINE}/intermediate.crt" -CAkey "${ONLINE}/intermediate.key" -CAcreateserial \
    -extfile "${CONF}" -extensions v3_server \
    -out "${ONLINE}/control-plane.crt"
  chmod 644 "${ONLINE}/control-plane.crt"
fi
cat "${ONLINE}/control-plane.crt" "${ONLINE}/intermediate.crt" > "${ONLINE}/control-plane-chain.pem"

# --- FreeRADIUS EAP-TLS server certificate --------------------------------
new_key "${ONLINE}/radius.key" 3072
if [ ! -f "${ONLINE}/radius.crt" ]; then
  openssl req -new -sha256 \
    -key "${ONLINE}/radius.key" \
    -subj "/O=TrustFleet/CN=radius" \
    -out "${ONLINE}/radius.csr"
  openssl x509 -req -sha256 -days 365 \
    -in "${ONLINE}/radius.csr" \
    -CA "${ONLINE}/intermediate.crt" -CAkey "${ONLINE}/intermediate.key" -CAcreateserial \
    -extfile "${CONF}" -extensions v3_radius \
    -out "${ONLINE}/radius.crt"
  chmod 644 "${ONLINE}/radius.crt"
fi
cat "${ONLINE}/radius.crt" "${ONLINE}/intermediate.crt" > "${ONLINE}/radius-chain.crt"
chmod 644 "${ONLINE}/radius-chain.crt"

# Hashed trust store for FreeRADIUS ca_path CRL reloading.
mkdir -p "${ONLINE}/ca"
cp "${OFFLINE}/root.crt" "${ONLINE}/ca/root.crt"
cp "${ONLINE}/intermediate.crt" "${ONLINE}/ca/intermediate.crt"
chmod 644 "${ONLINE}/ca/root.crt" "${ONLINE}/ca/intermediate.crt"
openssl rehash "${ONLINE}/ca" >/dev/null 2>&1 || true
chmod 755 "${ONLINE}/ca"

echo "PKI ready under ${STATE_DIR}"
echo "  root:         ${OFFLINE}/root.crt"
echo "  intermediate: ${ONLINE}/intermediate.crt"
echo "  server:       ${ONLINE}/control-plane.crt"
openssl x509 -in "${ONLINE}/intermediate.crt" -noout -subject -ext basicConstraints

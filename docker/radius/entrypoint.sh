#!/usr/bin/env bash
# FreeRADIUS supervisor with a CRL refresh window.
#
# The Ubuntu 24.04 FreeRADIUS 3.2.3 package ships ca_path_reload_interval, but
# in testing it did not pick up a rewritten CRL. This supervisor polls the CRL
# hash every 3 seconds and restarts radiusd when it changes. On a newer
# FreeRADIUS, set crl_reload_interval instead and drop this loop.
set -euo pipefail

install -d -o root -g freerad -m 0750 /etc/freeradius/3.0/certs
if [ -f /pki/radius.key ]; then
  install -o root -g freerad -m 0640 /pki/radius.key /etc/freeradius/3.0/certs/radius.key
  install -o root -g freerad -m 0644 /pki/radius-chain.crt /etc/freeradius/3.0/certs/radius-chain.crt
fi

RADIUS_PID=""
start_radius() {
  freeradius -X &
  RADIUS_PID=$!
}

stop_radius() {
  if [ -n "${RADIUS_PID}" ] && kill -0 "${RADIUS_PID}" 2>/dev/null; then
    kill -TERM "${RADIUS_PID}" 2>/dev/null || true
    wait "${RADIUS_PID}" 2>/dev/null || true
  fi
}

trap 'stop_radius; exit 0' TERM INT
start_radius
LAST_CRL=""
if [ -f /pki/ca/crl.pem ]; then
  LAST_CRL="$(sha256sum /pki/ca/crl.pem | awk '{print $1}')"
fi

while true; do
  sleep 3
  if ! kill -0 "${RADIUS_PID}" 2>/dev/null; then
    wait "${RADIUS_PID}" 2>/dev/null || true
    start_radius
  fi
  if [ -f /pki/ca/crl.pem ]; then
    NEW_CRL="$(sha256sum /pki/ca/crl.pem | awk '{print $1}')"
    if [ "${NEW_CRL}" != "${LAST_CRL}" ]; then
      echo "TrustFleet: CRL changed, restarting FreeRADIUS to reload the revocation store"
      stop_radius
      start_radius
      LAST_CRL="${NEW_CRL}"
    fi
  fi
done

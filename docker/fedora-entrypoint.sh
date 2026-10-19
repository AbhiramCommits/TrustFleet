#!/usr/bin/env bash
# Container bootstrap for Fedora nodes. Anaconda is not available inside a
# container, so this entrypoint hands PID 1 to systemd and a first-boot unit
# executes the real Kickstart %post section through ks_post.py.
set -euo pipefail
mkdir -p /var/lib/trustfleet

# systemd-resolved bypasses Docker's embedded DNS (127.0.0.11) on Fedora.
# Use the resolver Docker mounted so service names such as `edge` resolve.
if [ -f /etc/nsswitch.conf ]; then
  sed -i 's/^hosts:.*/hosts:      files dns/' /etc/nsswitch.conf
fi
systemctl disable systemd-resolved.service >/dev/null 2>&1 || true

exec /sbin/init

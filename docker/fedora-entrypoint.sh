#!/usr/bin/env bash
# Container bootstrap for Fedora nodes. Anaconda is not available inside a
# container, so this entrypoint hands PID 1 to systemd and a first-boot unit
# executes the real Kickstart %post section through ks_post.py.
set -euo pipefail
mkdir -p /var/lib/trustfleet
exec /sbin/init

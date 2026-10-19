#!/usr/bin/env bash
# Container bootstrap for Ubuntu nodes. Seeds cloud-init with the Terraform-rendered
# user-data and hands PID 1 to systemd, exactly like a cloud instance's first boot.
set -euo pipefail

SEED=/var/lib/cloud/seed/nocloud
NODE_ID="${TF_NODE_ID:-trustfleet-node}"
mkdir -p "${SEED}" /var/lib/trustfleet

if [ -f /etc/trustfleet/cloud-init.yaml ]; then
  cp /etc/trustfleet/cloud-init.yaml "${SEED}/user-data"
else
  printf '#cloud-config\nruncmd:\n  - echo "no rendered user-data mounted"\n' > "${SEED}/user-data"
fi

cat > "${SEED}/meta-data" <<EOF
instance-id: ${NODE_ID}
local-hostname: ${NODE_ID}
EOF

# Network is managed by Docker; cloud-init must not try to reconfigure it.
printf 'network: {config: disabled}\n' > /etc/cloud/cloud.cfg.d/99-trustfleet-network.cfg
printf 'datasource_list: [ NoCloud, None ]\n' > /etc/cloud/cloud.cfg.d/98-trustfleet-datasource.cfg

exec /sbin/init

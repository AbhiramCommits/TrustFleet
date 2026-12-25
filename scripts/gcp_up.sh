#!/usr/bin/env bash
# Deploy TrustFleet to its own Google Cloud project: one control plane and two nodes with
# Secure Boot and a virtual TPM. Costs about $0.08 an hour until scripts/gcp_down.sh.
# usage: PROJECT_ID=... scripts/gcp_up.sh     (the project must exist and have billing)
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
: "${PROJECT_ID:?set the project to deploy to}"
state=runtime/gcp
mkdir -p "$state"
[ -f "$state/ssh_key" ] || ssh-keygen -q -t ed25519 -N '' -C trustfleet -f "$state/ssh_key"
[ -f "$state/operator_token" ] || (umask 077 && openssl rand -hex 24 > "$state/operator_token")

echo "== machines"
gcloud services enable compute.googleapis.com --project "$PROJECT_ID"
# shellcheck source=scripts/gcp_env.sh
. scripts/gcp_env.sh
terraform -chdir=terraform/envs/gcp init -input=false > /dev/null
terraform -chdir=terraform/envs/gcp apply -auto-approve -input=false
terraform -chdir=terraform/envs/gcp output -json > "$state/machines.json"
for host in control node-1 node-2; do
  for _ in $(seq 40); do remote "$host" true 2> /dev/null && break; sleep 3; done
  remote "$host" 'cloud-init status --wait > /dev/null'
done

echo "== expected values"
# Google reports each machine's attestation key, so this does not depend on the node's word.
for node in node-1 node-2; do
  gcloud compute instances get-shielded-identity "$node" --zone us-central1-a \
    --project "$PROJECT_ID" --format 'value(signingKey.ekPub)' > "$state/$node.pem"
done
python3 - "$state" <<'PY'
import json, pathlib, sys
state = pathlib.Path(sys.argv[1])
keys = {node: (state / f"{node}.pem").read_text() for node in ("node-1", "node-2")}
(state / "ak_registry.json").write_text(json.dumps(keys, indent=2) + "\n")
PY
# The first boot of a freshly created node-1 sets the boot measurements that all nodes must have.
[ -f "$state/golden_pcrs.json" ] || remote node-1 'sudo tpm2_pcrread sha256:0,1,4,7 -T device:/dev/tpmrm0' |
  python3 -c 'import json, re, sys
print(json.dumps({i: v.lower() for i, v in re.findall(r"(\d+)\s*: 0x([0-9A-F]{64})", sys.stdin.read())}, indent=2))' \
    > "$state/golden_pcrs.json"

echo "== control plane"
git ls-files -co --exclude-standard | COPYFILE_DISABLE=1 tar --no-xattrs -czf - -T - |
  remote control 'mkdir -p tf && tar -C tf -xzf -'
remote control 'mkdir -p tf/runtime/gcp'
for file in golden_pcrs.json ak_registry.json; do
  remote control "cat > tf/runtime/gcp/$file" < "$state/$file"
done
remote control "cat > tf/.env && chmod 600 tf/.env" <<ENV
TF_OPERATOR_TOKEN=$(cat "$state/operator_token")
TF_SESSION_SECRET=$(openssl rand -hex 24)
COMPOSE_FILE=docker-compose.yml:docker/compose.gcp.yml
ENV
remote control 'set -e; cd tf
  docker network inspect trustfleet > /dev/null 2>&1 || docker network create trustfleet > /dev/null
  docker build -q -f docker/Dockerfile.ca -t trustfleet/ca:0.1.0 .
  docker run --rm -v "$PWD/pki/state:/pki" trustfleet/ca:0.1.0 /app/pki/bootstrap_ca.sh /pki
  docker compose up -d ca control-plane edge
  docker run --rm -v "$PWD/agent:/src" -w /src rust:1.99-bookworm \
    sh -c "cargo build --release --locked && chown -R 1000:1000 target"
  sudo cat pki/state/online/root.crt > /tmp/root.crt'

echo "== nodes"
remote control 'cat /tmp/root.crt' > "$state/root.crt"
remote control 'cat tf/agent/target/release/trustfleet-agent' > "$state/trustfleet-agent"
for node in node-1 node-2; do
  tar -czf - -C "$state" root.crt trustfleet-agent -C "$PWD" node_bootstrap/enroll.py scripts/fake_tpm.py |
    remote "$node" "rm -rf /tmp/tf && mkdir /tmp/tf && tar -C /tmp/tf -xzf - &&
      sudo install -D -m 644 /tmp/tf/root.crt /etc/trustfleet/ca.crt &&
      sudo install -m 755 /tmp/tf/trustfleet-agent /usr/local/bin/trustfleet-agent &&
      sudo install -m 755 /tmp/tf/node_bootstrap/enroll.py /usr/local/bin/trustfleet-enroll.py &&
      sudo install -m 755 /tmp/tf/scripts/fake_tpm.py /usr/local/bin/fake_tpm.py"
  remote "$node" 'sudo tee /etc/trustfleet/node.json > /dev/null' <<JSON
{"node_id": "$node", "tpm": "device", "control_plane_url": "https://edge:8443",
 "pki_dir": "/var/lib/trustfleet/pki", "tpm_state_dir": "/var/lib/trustfleet/tpm"}
JSON
done
echo "ready: python3 scripts/gcp_attest.py"

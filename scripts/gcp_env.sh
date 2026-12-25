# Shared by the gcp_*.sh scripts. Source it from the repository root, with PROJECT_ID set.
# shellcheck shell=bash
GOOGLE_OAUTH_ACCESS_TOKEN="$(gcloud auth print-access-token)" # lasts an hour, never written down
TF_VAR_project_id="$PROJECT_ID"
TF_VAR_ssh_public_key="$(cat runtime/gcp/ssh_key.pub)"
TF_VAR_admin_cidr="$(curl -fsS -4 https://checkip.amazonaws.com)/32"
export GOOGLE_OAUTH_ACCESS_TOKEN TF_VAR_project_id TF_VAR_ssh_public_key TF_VAR_admin_cidr

remote() { # machine command...
  local ip
  ip="$(python3 -c 'import json, sys
d = json.load(open("runtime/gcp/machines.json"))
print({"control": d["control_ip"]["value"], **d["node_ips"]["value"]}[sys.argv[1]])' "$1")"
  shift
  ssh -i runtime/gcp/ssh_key -o IdentitiesOnly=yes -o UserKnownHostsFile=runtime/gcp/known_hosts \
    -o StrictHostKeyChecking=accept-new -o LogLevel=ERROR -o ConnectTimeout=10 "trustfleet@$ip" "$@"
}

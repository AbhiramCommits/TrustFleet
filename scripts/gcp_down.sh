#!/usr/bin/env bash
# Delete the machines, then the whole Google Cloud project, so nothing keeps costing money.
# usage: PROJECT_ID=... scripts/gcp_down.sh
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
: "${PROJECT_ID:?set the project to delete}"
# shellcheck source=scripts/gcp_env.sh
. scripts/gcp_env.sh
terraform -chdir=terraform/envs/gcp destroy -auto-approve -input=false
for kind in instances disks addresses snapshots; do
  left="$(gcloud compute "$kind" list --project "$PROJECT_ID" --format 'value(name)' 2> /dev/null)"
  [ -z "$left" ] || { echo "still there: $kind $left"; exit 1; }
done
gcloud billing projects unlink "$PROJECT_ID" > /dev/null
gcloud projects delete "$PROJECT_ID" --quiet
gcloud projects describe "$PROJECT_ID" --format 'value(projectId, lifecycleState)'
rm -rf runtime/gcp

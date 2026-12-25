#!/usr/bin/env bash
# Create the AWS network, CA machine and node. Terraform shows the plan and asks first.
# Costs about $0.05 an hour until scripts/aws_down.sh. Set a budget alert in your account before.
# usage: AWS_PROFILE=... scripts/aws_up.sh
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
# The root certificate from `make setup`, so that nodes can check the control plane.
root=pki/state/offline/root.crt
[ ! -f "$root" ] || export TF_VAR_ca_bundle_pem="${TF_VAR_ca_bundle_pem:-$(cat "$root")}"
terraform -chdir=terraform/envs/dev init -input=false > /dev/null
terraform -chdir=terraform/envs/dev apply "$@"
echo "ready: python3 scripts/aws_check.py"

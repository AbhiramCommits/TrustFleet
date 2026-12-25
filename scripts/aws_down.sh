#!/usr/bin/env bash
# Delete everything scripts/aws_up.sh created and check that nothing tagged project=trustfleet is left.
# usage: AWS_PROFILE=... scripts/aws_down.sh
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
terraform -chdir=terraform/envs/dev destroy "$@"
region="${AWS_REGION:-us-east-1}"
list() { aws ec2 "$1" --region "$region" --filters Name=tag:project,Values=trustfleet "${@:3}" --query "$2" --output text; }
left="$(list describe-instances 'Reservations[].Instances[].InstanceId' Name=instance-state-name,Values=pending,running,stopping,stopped
  list describe-vpcs 'Vpcs[].VpcId'
  list describe-volumes 'Volumes[].VolumeId')"
[ -z "$left" ] || { echo "still there: $left"; exit 1; }
echo "nothing left"

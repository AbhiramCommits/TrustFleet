#!/usr/bin/env python3
"""Check the machines from scripts/aws_up.sh: settings, first boot, and that nothing is reachable from here.

usage: AWS_PROFILE=... python3 scripts/aws_check.py [--out docs/aws_apply.json]
"""

from __future__ import annotations

import argparse
import json
import os
import socket
import subprocess
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
REGION = os.environ.get("AWS_REGION", "us-east-1")


def aws(*args: str) -> dict:
    run = subprocess.run(
        ["aws", *args, "--region", REGION, "--output", "json"],
        capture_output=True,
        text=True,
        check=True,
    )
    return json.loads(run.stdout)


def closed(address: str, port: int) -> bool:
    try:
        socket.create_connection((address, port), timeout=5).close()
    except OSError:
        return True
    return False


def console(instance: str) -> str:
    return (
        aws("ec2", "get-console-output", "--instance-id", instance, "--latest").get("Output") or ""
    )


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path)
    args = parser.parse_args()
    output = subprocess.run(
        ["terraform", f"-chdir={ROOT}/terraform/envs/dev", "output", "-json", "instance_ids"],
        capture_output=True,
        text=True,
        check=True,
    )
    ids = json.loads(output.stdout)
    report: dict[str, dict] = {}
    for role, instance in ids.items():
        info = aws("ec2", "describe-instances", "--instance-ids", instance)["Reservations"][0][
            "Instances"
        ][0]
        volume = aws(
            "ec2", "describe-volumes", "--filters", f"Name=attachment.instance-id,Values={instance}"
        )["Volumes"][0]
        report[role] = {
            "type": info["InstanceType"],
            "running": info["State"]["Name"] == "running",
            "metadata_needs_token": info["MetadataOptions"]["HttpTokens"] == "required",
            "disk_encrypted": volume["Encrypted"],
            "ports_closed_from_outside": all(
                closed(info["PublicIpAddress"], port) for port in (22, 443)
            ),
        }
    started = time.time()
    while (
        "first boot complete" not in (text := console(ids["node"])) and time.time() - started < 600
    ):
        time.sleep(15)
    report["node"]["first_boot_finished"] = "first boot complete" in text
    report["node"]["tpm_service_active"] = "software TPM: active" in text
    outcome = next(
        (
            line.split("enrollment: ", 1)[1].strip()
            for line in text.splitlines()
            if "enrollment: " in line
        ),
        "",
    )
    # No control plane runs on AWS, so failing to reach it is the expected end.
    report["node"]["enrollment_asked_for_control_plane"] = outcome.startswith(
        "CONTROL_PLANE_UNREACHABLE"
    )
    report["node"]["enrollment_outcome"] = outcome
    print(json.dumps(report, indent=2))
    if args.out:
        args.out.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    return int(not all(value for checks in report.values() for value in checks.values()))


if __name__ == "__main__":
    raise SystemExit(main())

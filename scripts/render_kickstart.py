#!/usr/bin/env python3
"""Render the Fedora Kickstart template with representative values.

Used by `make lint` so ksvalidator checks the real rendered artifact without
requiring Terraform or AWS credentials.
"""

from __future__ import annotations

import json
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
TEMPLATE = REPO / "kickstart" / "fedora-node.ks.tftpl"
OUT = REPO / "runtime" / "onprem" / "kickstart-validation.ks"


def render() -> str:
    values = {
        "node_id": "trustfleet-node-fedora",
        "node_role": "worker",
        "control_plane_url": "https://edge:8443",
        "ca_url": "https://edge:8443",
        "expected_pcrs_json": json.dumps(
            json.loads((REPO / "docs" / "golden_pcrs.json").read_text()), separators=(",", ":")
        ),
        "measurements": (REPO / "measurements" / "clean.txt").read_text(),
        "enroll_script": (REPO / "node_bootstrap" / "enroll.py").read_text(),
        "ca_bundle_pem": (
            (REPO / "pki" / "state" / "offline" / "root.crt").read_text()
            if (REPO / "pki" / "state" / "offline" / "root.crt").exists()
            else ""
        ),
        "agent_binary_path": "/usr/local/bin/trustfleet-agent",
    }
    text = TEMPLATE.read_text()
    for key, value in values.items():
        text = text.replace("${" + key + "}", value)
    return text


def main() -> int:
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(render())
    print(OUT)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

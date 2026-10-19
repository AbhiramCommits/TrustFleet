#!/usr/bin/env python3
"""End-to-end enrollment check against the live on-prem stack.

Forces a fresh enrollment on both good nodes (real swtpm quote, real CA) and
on the tampered node, then verifies the issued chain with openssl.
"""

from __future__ import annotations

import subprocess
import sys

GOOD = ["trustfleet-node-ubuntu", "trustfleet-node-fedora"]
TAMPERED = "trustfleet-node-tampered"


def sh(cmd: list[str], timeout: int = 300) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, check=False)


def enroll(container: str) -> subprocess.CompletedProcess:
    return sh(
        [
            "docker",
            "exec",
            container,
            "python3",
            "/usr/local/bin/trustfleet-enroll.py",
            "--config",
            "/etc/trustfleet/node.json",
            "--force",
        ]
    )


def main() -> int:
    failures = 0
    for node in GOOD:
        proc = enroll(node)
        if proc.returncode != 0 or "ISSUED" not in proc.stdout:
            print(f"FAIL enroll node={node} rc={proc.returncode}\n{proc.stdout}\n{proc.stderr}")
            failures += 1
            continue
        line = next(line for line in proc.stdout.splitlines() if line.startswith("ISSUED"))
        print(f"ISSUED {node}: {line}")
        verify = sh(
            [
                "docker",
                "exec",
                node,
                "openssl",
                "verify",
                "-CAfile",
                "/etc/trustfleet/ca.crt",
                "-untrusted",
                "/var/lib/trustfleet/pki/chain.pem",
                "/var/lib/trustfleet/pki/node.crt",
            ]
        )
        if verify.returncode != 0:
            print(f"FAIL chain node={node}: {verify.stderr}")
            failures += 1
        else:
            print(f"PASS chain node={node}: {verify.stdout.strip()}")

    proc = enroll(TAMPERED)
    if proc.returncode == 1 and "REJECTED_PCR_MISMATCH" in proc.stdout:
        print(f"REJECTED_PCR_MISMATCH node={TAMPERED}: tampered kernel measurement refused")
    else:
        print(
            f"FAIL tampered node was not rejected (rc={proc.returncode})\n{proc.stdout}\n{proc.stderr}"
        )
        failures += 1

    if failures:
        print(f"E2E FAIL ({failures} failures)")
        return 1
    print("E2E PASS: both good nodes issued, tampered node rejected")
    return 0


if __name__ == "__main__":
    sys.exit(main())

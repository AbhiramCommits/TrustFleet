"""Integration tests that exercise live containers and a real swtpm quote."""

from __future__ import annotations

import subprocess

import pytest

pytestmark = pytest.mark.integration


def _docker_available() -> bool:
    proc = subprocess.run(
        ["docker", "inspect", "trustfleet-node-tampered"], capture_output=True, check=False
    )
    return proc.returncode == 0


@pytest.fixture(scope="module")
def stack():
    if not _docker_available():
        pytest.skip("on-prem stack is not running (run `make up` first)")
    return True


def _enroll(container: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        [
            "docker",
            "exec",
            container,
            "python3",
            "/usr/local/bin/trustfleet-enroll.py",
            "--config",
            "/etc/trustfleet/node.json",
            "--force",
        ],
        capture_output=True,
        text=True,
        timeout=300,
        check=False,
    )


def test_real_swtpm_tampered_kernel_rejected(stack):
    proc = _enroll("trustfleet-node-tampered")
    assert proc.returncode == 1, proc.stdout + proc.stderr
    assert "REJECTED_PCR_MISMATCH" in proc.stdout


def test_real_swtpm_good_node_issued_and_chain_valid(stack):
    proc = _enroll("trustfleet-node-ubuntu")
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "ISSUED" in proc.stdout
    verify = subprocess.run(
        [
            "docker",
            "exec",
            "trustfleet-node-ubuntu",
            "openssl",
            "verify",
            "-CAfile",
            "/etc/trustfleet/ca.crt",
            "-untrusted",
            "/var/lib/trustfleet/pki/chain.pem",
            "/var/lib/trustfleet/pki/node.crt",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert verify.returncode == 0, verify.stderr

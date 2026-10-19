"""Full lifecycle against the live stack, including dashboard-driven revocation."""

from __future__ import annotations

import subprocess
import sys

import pytest

pytestmark = pytest.mark.integration


def test_e2e_lifecycle_script_passes():
    proc = subprocess.run(
        [sys.executable, "scripts/e2e_lifecycle.py"],
        capture_output=True,
        text=True,
        timeout=600,
        check=False,
    )
    print(proc.stdout)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "agent mTLS rejected after revocation" in proc.stdout
    assert "EAP-TLS revoked cert FAILURE" in proc.stdout
    assert "EAP-TLS green after rotation" in proc.stdout
    assert "E2E_LIFECYCLE PASS" in proc.stdout

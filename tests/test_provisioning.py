from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parent.parent


def test_cloudinit_contains_first_boot_units():
    text = (REPO / "cloudinit" / "ubuntu-node.yaml.tftpl").read_text()
    assert "Before=trustfleet-agent.service" in text
    assert "trustfleet-enroll.service" in text
    assert "trustfleet-rotate.timer" in text
    assert "tpm2-tools" in text


def test_kickstart_contains_tpm_and_post():
    text = (REPO / "kickstart" / "fedora-node.ks.tftpl").read_text()
    assert "%packages" in text
    assert "tpm2-tools" in text
    assert "ima_policy=tcb" in text
    assert "%post --erroronfail" in text


def test_kickstart_passes_ksvalidator():
    import sys

    candidate = Path(sys.executable).parent / "ksvalidator"
    validator = str(candidate) if candidate.exists() else shutil.which("ksvalidator")
    if validator is None:
        pytest.skip("ksvalidator (pykickstart) is not installed")
    subprocess.run(
        ["python3", str(REPO / "scripts" / "render_kickstart.py")],
        check=True,
        capture_output=True,
    )
    rendered = REPO / "runtime" / "onprem" / "kickstart-validation.ks"
    proc = subprocess.run(
        [validator, "-v", "F40", str(rendered)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr + proc.stdout


def test_ks_post_executor_extracts_post():
    import sys

    sys.path.insert(0, str(REPO / "node_bootstrap"))
    from ks_post import extract_post

    script = extract_post("#version=RHEL\n%packages\n%end\n%post --erroronfail\necho hi\n%end\n")
    assert script == "echo hi\n"

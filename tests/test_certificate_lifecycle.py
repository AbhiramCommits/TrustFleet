"""Expiry, rotation and forged certificates at the agent endpoint."""

from __future__ import annotations

import subprocess
from datetime import UTC, datetime
from pathlib import Path
from urllib.parse import quote

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from fastapi.testclient import TestClient

from control_plane.app import create_app

from .conftest import make_csr, make_settings, make_test_ca

NODE = "node-test-01"


@pytest.fixture
def stack(tmp_path: Path):
    ca = make_test_ca(tmp_path / "ca")
    app = create_app(make_settings(tmp_path / "ca"), ca)
    with TestClient(app) as client:
        yield client, ca


def heartbeat(client: TestClient, pem: str, serial: str):
    return client.post(
        "/v1/agent/heartbeat",
        json={"node_id": NODE, "cert_serial": serial, "pcr_digest": "00" * 32},
        headers={"x-client-cert": quote(pem, safe="")},
    )


def test_expired_certificate_is_refused(stack):
    client, ca = stack
    ca.leaf_lifetime_hours = -0.01  # ended 36 seconds ago
    issued = ca.issue(make_csr(NODE)[0], NODE)
    cert = x509.load_pem_x509_certificate(issued.certificate_pem.encode())
    assert cert.not_valid_after_utc <= datetime.now(UTC)

    refused = heartbeat(client, issued.certificate_pem, issued.serial)
    assert refused.status_code == 403
    assert refused.json()["detail"]["error_code"] == "REJECTED_EXPIRED"


def test_rotation_gives_a_new_key_and_serial_and_the_old_one_can_be_revoked(stack):
    client, ca = stack
    old = ca.issue(make_csr(NODE)[0], NODE)
    new = ca.issue(make_csr(NODE)[0], NODE)
    assert old.serial != new.serial
    # Both work for a while, so a node can change certificates without a gap.
    assert heartbeat(client, old.certificate_pem, old.serial).status_code == 200
    assert heartbeat(client, new.certificate_pem, new.serial).status_code == 200

    ca.revoke(old.serial, "superseded")
    refused = heartbeat(client, old.certificate_pem, old.serial)
    assert refused.json()["detail"]["error_code"] == "REJECTED_REVOKED"
    assert heartbeat(client, new.certificate_pem, new.serial).status_code == 200


def test_forged_certificate_with_a_known_serial_is_refused(stack, tmp_path):
    client, ca = stack
    real = ca.issue(make_csr(NODE)[0], NODE)
    other_ca = make_test_ca(tmp_path / "other")
    forged = other_ca.issue(make_csr(NODE)[0], NODE)
    refused = heartbeat(client, forged.certificate_pem, real.serial)
    assert refused.status_code == 403
    assert refused.json()["detail"]["error_code"] == "REJECTED_UNTRUSTED_ISSUER"


@pytest.mark.parametrize("hours,accepted", [(24, True), (-0.01, False)])
def test_openssl_agrees_about_expiry(stack, tmp_path, hours, accepted):
    _, ca = stack
    ca.leaf_lifetime_hours = hours
    issued = ca.issue(make_csr(NODE)[0], NODE)
    leaf, root, chain = (tmp_path / name for name in ("leaf.pem", "root.pem", "chain.pem"))
    leaf.write_text(issued.certificate_pem)
    root.write_bytes(ca.root_cert.public_bytes(serialization.Encoding.PEM))
    chain.write_text(issued.chain_pem)
    result = subprocess.run(
        ["openssl", "verify", "-CAfile", str(root), "-untrusted", str(chain), str(leaf)],
        capture_output=True,
        text=True,
    )
    assert (result.returncode == 0) is accepted, result.stdout + result.stderr

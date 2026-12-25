from __future__ import annotations

from urllib.parse import quote

import pytest
from fastapi.testclient import TestClient

from control_plane.app import create_app
from control_plane.attestation import NonceStore
from tests.conftest import GOLDEN, build_quote, make_csr, make_settings

NODE = "node-test-01"


@pytest.fixture
def api(tmp_path):
    from tests.conftest import make_test_ca

    ca = make_test_ca(tmp_path)
    cfg = make_settings(tmp_path)
    app = create_app(settings=cfg, ca=ca, nonce_store=NonceStore(ttl_seconds=120))
    with TestClient(app) as client:
        yield client, ca, cfg


def _enroll(client, ca, node_id=NODE, pcrs=None, csr_pem=None, nonce=None, ak_key=None):
    pcrs = pcrs or GOLDEN
    nonce = nonce or client.post("/v1/nonce", json={"node_id": node_id}).json()["nonce"]
    csr_pem = csr_pem or make_csr(node_id)[0]
    body, sig, pcr_bin, ak_pem = build_quote(nonce, pcrs, ak_key)
    import base64

    return client.post(
        "/v1/enroll",
        json={
            "node_id": node_id,
            "csr_pem": csr_pem,
            "ak_pub_pem": ak_pem,
            "quote_msg_b64": base64.b64encode(body).decode(),
            "quote_sig_b64": base64.b64encode(sig).decode(),
            "pcr_bin_b64": base64.b64encode(pcr_bin).decode(),
            "nonce": nonce,
        },
    )


def test_happy_path_enrollment(api, ak_key):
    client, ca, _ = api
    response = _enroll(client, ca, ak_key=ak_key)
    assert response.status_code == 200, response.text
    payload = response.json()
    assert payload["serial"]
    assert "BEGIN CERTIFICATE" in payload["certificate_pem"]
    record = ca.get_certificate(payload["serial"])
    assert record["node_id"] == NODE
    assert record["pcr_digest"]
    assert record["ak_fingerprint"]


def test_tampered_kernel_rejected(api, ak_key):
    client, ca, _ = api
    import hashlib

    tampered = dict(GOLDEN)
    tampered["4"] = hashlib.sha256(b"evil kernel").hexdigest()
    response = _enroll(client, ca, pcrs=tampered, ak_key=ak_key)
    assert response.status_code == 403
    assert response.json()["error_code"] == "REJECTED_PCR_MISMATCH"


def test_replayed_nonce_rejected(api, ak_key):
    client, ca, _ = api
    response = _enroll(client, ca, ak_key=ak_key)
    assert response.status_code == 200
    nonce = client.post("/v1/nonce", json={"node_id": NODE}).json()["nonce"]
    # First use succeeds, second use of the same nonce must fail before signatures.
    first = _enroll(client, ca, nonce=nonce, ak_key=ak_key)
    assert first.status_code == 200
    second = _enroll(client, ca, nonce=nonce, ak_key=ak_key)
    assert second.status_code == 403
    assert second.json()["error_code"] == "REJECTED_NONCE_REPLAYED"


def test_expired_nonce_rejected(tmp_path, ak_key):
    from control_plane.app import create_app
    from tests.conftest import make_test_ca

    clock = [1000.0]
    ca = make_test_ca(tmp_path)
    store = NonceStore(ttl_seconds=5, now=lambda: clock[0])
    app = create_app(settings=make_settings(tmp_path), ca=ca, nonce_store=store)
    with TestClient(app) as client:
        nonce = client.post("/v1/nonce", json={"node_id": NODE}).json()["nonce"]
        clock[0] += 6
        response = _enroll(client, ca, nonce=nonce, ak_key=ak_key)
    assert response.status_code == 403
    assert response.json()["error_code"] == "REJECTED_NONCE_EXPIRED"


def test_csr_san_mismatch_rejected(api, ak_key):
    client, ca, _ = api
    csr, _ = make_csr(NODE, san_uri="trustfleet://fleet/impostor")
    response = _enroll(client, ca, csr_pem=csr, ak_key=ak_key)
    assert response.status_code == 403
    assert response.json()["error_code"] == "REJECTED_CSR_SAN_MISMATCH"


def test_csr_ca_true_rejected(api, ak_key):
    client, ca, _ = api
    csr, _ = make_csr(NODE, ca_true=True)
    response = _enroll(client, ca, csr_pem=csr, ak_key=ak_key)
    assert response.status_code == 403
    assert response.json()["error_code"] == "REJECTED_CSR_CA_TRUE"


def test_crl_endpoint(api):
    client, _, _ = api
    response = client.get("/v1/crl")
    assert response.status_code == 200
    assert b"BEGIN X509 CRL" in response.content


def test_heartbeat_requires_client_cert(api):
    client, _, _ = api
    response = client.post(
        "/v1/agent/heartbeat",
        json={"node_id": NODE, "pcr_digest": "aa" * 32, "cert_serial": "01"},
    )
    assert response.status_code == 401


def test_heartbeat_accepts_valid_cert_and_rejects_revoked(api, ak_key):
    client, ca, cfg = api
    csr, _ = make_csr(NODE)
    issued = ca.issue(csr, NODE, pcr_digest="aa" * 32)
    header = {"x-client-cert": quote(issued.certificate_pem, safe="")}
    payload = {
        "node_id": NODE,
        "pcr_digest": "aa" * 32,
        "cert_serial": issued.serial,
    }
    ok = client.post("/v1/agent/heartbeat", json=payload, headers=header)
    assert ok.status_code == 200, ok.text
    assert ok.json()["node_id"] == NODE

    mismatch = client.post(
        "/v1/agent/heartbeat",
        json={**payload, "node_id": "node-other"},
        headers=header,
    )
    assert mismatch.status_code == 403
    assert mismatch.json()["detail"]["error_code"] == "REJECTED_IDENTITY_MISMATCH"

    ca.revoke(issued.serial, "key_compromise")
    revoked = client.post("/v1/agent/heartbeat", json=payload, headers=header)
    assert revoked.status_code == 403
    assert revoked.json()["detail"]["error_code"] == "REJECTED_REVOKED"


def test_revoke_endpoint_requires_operator_token(api):
    client, ca, _ = api
    issued = ca.issue(make_csr(NODE)[0], NODE)
    denied = client.post("/v1/revoke", json={"serial": issued.serial})
    assert denied.status_code == 401
    allowed = client.post(
        "/v1/revoke",
        json={"serial": issued.serial, "reason": "superseded"},
        headers={"x-operator-token": "test-operator-token"},
    )
    assert allowed.status_code == 200
    assert ca.is_revoked(issued.serial)


def test_only_the_registered_tpm_key_can_enroll(tmp_path, ak_key):
    """A software TPM can reproduce the expected PCRs, but not the node's own key."""
    import json
    from dataclasses import replace

    from cryptography.hazmat.primitives.asymmetric import rsa

    from tests.conftest import make_test_ca

    registry = tmp_path / "ak_registry.json"
    registry.write_text(json.dumps({NODE: build_quote("00", GOLDEN, ak_key)[3]}))
    ca = make_test_ca(tmp_path)
    cfg = replace(make_settings(tmp_path), ak_registry=registry)
    with TestClient(create_app(settings=cfg, ca=ca)) as client:
        assert _enroll(client, ca, ak_key=ak_key).status_code == 200
        other = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        refused = _enroll(client, ca, ak_key=other)
        assert refused.status_code == 403
        assert refused.json()["error_code"] == "REJECTED_AK_UNKNOWN"
        unknown = _enroll(client, ca, node_id="node-test-02", ak_key=ak_key)
        assert unknown.json()["error_code"] == "REJECTED_NODE_UNKNOWN"

from __future__ import annotations

import subprocess
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from control_plane.ca import PolicyError
from tests.conftest import make_csr

NODE = "node-test-01"


def test_issue_valid_leaf(ca, tmp_path: Path):
    csr, key = make_csr(NODE)
    issued = ca.issue(csr, NODE, pcr_digest="aa" * 32, ak_fingerprint="bb" * 32)
    leaf = x509.load_pem_x509_certificate(issued.certificate_pem.encode())
    assert leaf.subject.get_attributes_for_oid(x509.NameOID.COMMON_NAME)[0].value == NODE
    uris = leaf.extensions.get_extension_for_class(
        x509.SubjectAlternativeName
    ).value.get_values_for_type(x509.UniformResourceIdentifier)
    assert uris == [f"trustfleet://fleet/{NODE}"]
    eku = leaf.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
    assert x509.oid.ExtendedKeyUsageOID.CLIENT_AUTH in eku
    assert x509.oid.ExtendedKeyUsageOID.SERVER_AUTH in eku
    assert leaf.not_valid_after_utc.timestamp() - leaf.not_valid_before_utc.timestamp() < 25 * 3600
    assert ca.get_certificate(issued.serial)["node_id"] == NODE


def test_chain_verifies_with_openssl(ca, tmp_path: Path):
    csr, _ = make_csr(NODE)
    issued = ca.issue(csr, NODE)
    leaf_path = tmp_path / "leaf.pem"
    leaf_path.write_text(issued.certificate_pem)
    intermediate = tmp_path / "intermediate.pem"
    intermediate.write_bytes(ca.intermediate_cert.public_bytes(serialization.Encoding.PEM))
    root = tmp_path / "root.pem"
    root.write_bytes(ca.root_cert.public_bytes(serialization.Encoding.PEM))
    proc = subprocess.run(
        [
            "openssl",
            "verify",
            "-CAfile",
            str(root),
            "-untrusted",
            str(intermediate),
            str(leaf_path),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr + proc.stdout


def test_leaf_directly_issued_by_intermediate(ca):
    csr, _ = make_csr(NODE)
    issued = ca.issue(csr, NODE)
    leaf = x509.load_pem_x509_certificate(issued.certificate_pem.encode())
    leaf.verify_directly_issued_by(ca.intermediate_cert)


def test_csr_san_mismatch_rejected(ca):
    csr, _ = make_csr(NODE, san_uri="trustfleet://fleet/impostor")
    with pytest.raises(PolicyError) as err:
        ca.issue(csr, NODE)
    assert err.value.code == "REJECTED_CSR_SAN_MISMATCH"


def test_csr_cn_mismatch_rejected(ca):
    csr, _ = make_csr("other-node")
    with pytest.raises(PolicyError) as err:
        ca.issue(csr, NODE)
    assert err.value.code == "REJECTED_CSR_CN_MISMATCH"


def test_csr_ca_true_rejected(ca):
    csr, _ = make_csr(NODE, ca_true=True)
    with pytest.raises(PolicyError) as err:
        ca.issue(csr, NODE)
    assert err.value.code == "REJECTED_CSR_CA_TRUE"


def test_csr_weak_rsa_rejected(ca):
    weak = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    csr, _ = make_csr(NODE, key=weak)
    with pytest.raises(PolicyError) as err:
        ca.issue(csr, NODE)
    assert err.value.code == "REJECTED_CSR_WEAK_KEY"


def test_revocation_writes_crl(ca):
    csr, _ = make_csr(NODE)
    issued = ca.issue(csr, NODE)
    ca.revoke(issued.serial, "key_compromise")
    assert ca.is_revoked(issued.serial)
    crl = x509.load_pem_x509_crl(ca.read_crl_pem().encode())
    serials = {entry.serial_number for entry in crl}
    assert int(issued.serial, 16) in serials
    ca.intermediate_cert.public_key().verify(
        crl.signature,
        crl.tbs_certlist_bytes,
        __import__(
            "cryptography.hazmat.primitives.asymmetric.padding", fromlist=["PKCS1v15"]
        ).PKCS1v15(),
        crl.signature_hash_algorithm,
    )
    assert ca.get_certificate(issued.serial)["reason"] == "key_compromise"


def test_revoke_unknown_serial(ca):
    with pytest.raises(PolicyError) as err:
        ca.revoke("DEADBEEF")
    assert err.value.code == "UNKNOWN_SERIAL"


def test_leaf_lifetime_is_short(ca):
    csr, _ = make_csr(NODE)
    issued = ca.issue(csr, NODE)
    leaf = x509.load_pem_x509_certificate(issued.certificate_pem.encode())
    delta = leaf.not_valid_after_utc - leaf.not_valid_before_utc
    assert 23.9 * 3600 < delta.total_seconds() < 24.2 * 3600


def test_audit_log_records_issuance(ca):
    csr, _ = make_csr(NODE)
    ca.issue(csr, NODE)
    import sqlite3

    with sqlite3.connect(ca.db_path) as conn:
        rows = conn.execute("SELECT event, outcome FROM audit").fetchall()
    assert ("enroll", "ISSUED") in rows

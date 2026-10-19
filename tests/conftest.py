"""Shared fixtures: a throwaway CA and synthetic TPM quote builder.

The synthetic quote here matches the TPMS_ATTEST wire format byte-for-byte so
signature, nonce, PCR digest, and golden-policy checks are exercised for real.
The tampered-kernel case is also executed against a real swtpm quote in e2e.
"""

from __future__ import annotations

import json
import struct
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.x509.oid import NameOID

from control_plane.attestation import GoldenPCRPolicy
from control_plane.ca import CertificateAuthority
from control_plane.settings import settings as base_settings

REPO = Path(__file__).resolve().parent.parent
GOLDEN = json.loads((REPO / "docs" / "golden_pcrs.json").read_text())


def make_test_ca(directory: Path) -> CertificateAuthority:
    online = directory / "online"
    online.mkdir(parents=True, exist_ok=True)
    root_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    root_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Test Root CA")])
    now = datetime.now(UTC)
    root_cert = (
        x509.CertificateBuilder()
        .subject_name(root_name)
        .issuer_name(root_name)
        .public_key(root_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=3650))
        .add_extension(x509.BasicConstraints(ca=True, path_length=1), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=True,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .sign(root_key, hashes.SHA256())
    )
    intermediate_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    intermediate_cert = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Test Intermediate CA")]))
        .issuer_name(root_cert.subject)
        .public_key(intermediate_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=1825))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=True,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .sign(root_key, hashes.SHA256())
    )
    (online / "intermediate.crt").write_bytes(
        intermediate_cert.public_bytes(serialization.Encoding.PEM)
    )
    (online / "intermediate.key").write_bytes(
        intermediate_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    (online / "root.crt").write_bytes(root_cert.public_bytes(serialization.Encoding.PEM))
    (online / "chain.pem").write_bytes(
        intermediate_cert.public_bytes(serialization.Encoding.PEM)
        + root_cert.public_bytes(serialization.Encoding.PEM)
    )
    return CertificateAuthority(online_dir=online, db_path=directory / "ledger.sqlite3")


def make_settings(directory: Path):
    online = directory / "online"
    return replace(
        base_settings,
        state_dir=online,
        pki_dir=directory,
        golden_pcrs=REPO / "docs" / "golden_pcrs.json",
        db_path=directory / "ledger.sqlite3",
        nonce_ttl_seconds=120,
        leaf_lifetime_hours=24,
        server_cert=online / "control-plane.crt",
        server_key=online / "control-plane.key",
        ca_cert=online / "chain.pem",
        operator_token="test-operator-token",
    )


def make_csr(
    node_id: str = "node-test-01",
    *,
    key: rsa.RSAPrivateKey | None = None,
    san_uri: str | None = None,
    ca_true: bool = False,
) -> tuple[str, rsa.RSAPrivateKey]:
    key = key or rsa.generate_private_key(public_exponent=65537, key_size=3072)
    builder = x509.CertificateSigningRequestBuilder().subject_name(
        x509.Name(
            [
                x509.NameAttribute(NameOID.ORGANIZATION_NAME, "TrustFleet Fleet"),
                x509.NameAttribute(NameOID.COMMON_NAME, node_id),
            ]
        )
    )
    builder = builder.add_extension(
        x509.SubjectAlternativeName(
            [x509.UniformResourceIdentifier(san_uri or f"trustfleet://fleet/{node_id}")]
        ),
        critical=False,
    )
    if ca_true:
        builder = builder.add_extension(
            x509.BasicConstraints(ca=True, path_length=None), critical=True
        )
    csr = builder.sign(key, hashes.SHA256())
    return csr.public_bytes(serialization.Encoding.PEM).decode(), key


def build_quote(
    nonce_hex: str,
    pcrs: dict[str, str],
    ak_key: rsa.RSAPrivateKey,
    selection: tuple[int, ...] = (0, 1, 4, 7),
) -> tuple[bytes, bytes, bytes, str]:
    indices = sorted(selection)
    pcr_bin = b"".join(bytes.fromhex(pcrs[str(index)]) for index in indices)
    digest = hashes.Hash(hashes.SHA256())
    digest.update(pcr_bin)
    pcr_digest = digest.finalize()

    bitmap = bytearray(3)
    for index in indices:
        bitmap[index // 8] |= 1 << (index % 8)

    nonce = bytes.fromhex(nonce_hex)
    body = struct.pack(">IH", 0xFF544347, 0x8018)
    body += struct.pack(">H", 0) + struct.pack(">H", len(nonce)) + nonce
    body += struct.pack(">QIIB", 0, 0, 0, 1) + b"\x00" * 8
    body += struct.pack(">I", 1) + struct.pack(">H", 0x000B) + bytes([3]) + bytes(bitmap)
    body += struct.pack(">H", 32) + pcr_digest
    signature = ak_key.sign(body, padding.PKCS1v15(), hashes.SHA256())
    sig_blob = struct.pack(">HHH", 0x0014, 0x000B, len(signature)) + signature
    ak_pem = (
        ak_key.public_key()
        .public_bytes(
            serialization.Encoding.PEM,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        .decode()
    )
    return body, sig_blob, pcr_bin, ak_pem


@pytest.fixture(scope="session")
def ak_key() -> rsa.RSAPrivateKey:
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


@pytest.fixture
def ca(tmp_path: Path) -> CertificateAuthority:
    return make_test_ca(tmp_path)


@pytest.fixture
def golden() -> GoldenPCRPolicy:
    return GoldenPCRPolicy(GOLDEN)

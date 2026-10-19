from __future__ import annotations

import hashlib

import pytest

from control_plane.attestation import (
    AttestationError,
    GoldenPCRPolicy,
    NonceStore,
    parse_quote,
    verify_quote,
)
from tests.conftest import GOLDEN, build_quote


def verify(pcrs, ak_key, nonce="ab" * 32, golden_values=None):
    nonce = nonce if isinstance(nonce, str) else nonce
    body, sig, pcr_bin, ak_pem = build_quote(nonce, pcrs, ak_key)
    policy = GoldenPCRPolicy(golden_values or GOLDEN)
    return verify_quote(
        ak_pub_pem=ak_pem,
        quote_msg=body,
        signature=sig,
        pcr_bin=pcr_bin,
        nonce_hex=nonce,
        golden=policy,
    )


def test_valid_quote_passes(ak_key):
    result = verify(GOLDEN, ak_key)
    assert (
        result["pcr_digest"]
        == hashlib.sha256(b"".join(bytes.fromhex(GOLDEN[str(p)]) for p in (0, 1, 4, 7))).hexdigest()
    )
    assert len(result["ak_fingerprint"]) == 64


def test_parse_quote_selection(ak_key):
    body, _, _, _ = build_quote("cd" * 32, GOLDEN, ak_key)
    quote = parse_quote(body)
    assert quote.selection[0x000B] == [0, 1, 4, 7]
    assert quote.extra_data == bytes.fromhex("cd" * 32)


def test_tampered_kernel_pcr_rejected(ak_key):
    tampered = dict(GOLDEN)
    tampered["4"] = hashlib.sha256(b"evil kernel").hexdigest()
    with pytest.raises(AttestationError) as err:
        verify(tampered, ak_key)
    assert err.value.code == "REJECTED_PCR_MISMATCH"
    assert "4" in err.value.extra["mismatches"]


def test_bad_signature_rejected(ak_key):
    body, sig, pcr_bin, ak_pem = build_quote("ef" * 32, GOLDEN, ak_key)
    broken = bytearray(sig)
    broken[-1] ^= 0xFF
    with pytest.raises(AttestationError) as err:
        verify_quote(
            ak_pub_pem=ak_pem,
            quote_msg=body,
            signature=bytes(broken),
            pcr_bin=pcr_bin,
            nonce_hex="ef" * 32,
            golden=GoldenPCRPolicy(GOLDEN),
        )
    assert err.value.code == "REJECTED_BAD_SIGNATURE"


def test_nonce_mismatch_rejected(ak_key):
    body, sig, pcr_bin, ak_pem = build_quote("11" * 32, GOLDEN, ak_key)
    with pytest.raises(AttestationError) as err:
        verify_quote(
            ak_pub_pem=ak_pem,
            quote_msg=body,
            signature=sig,
            pcr_bin=pcr_bin,
            nonce_hex="22" * 32,
            golden=GoldenPCRPolicy(GOLDEN),
        )
    assert err.value.code == "REJECTED_NONCE_MISMATCH"


def test_pcr_bank_tamper_breaks_signed_digest(ak_key):
    body, sig, pcr_bin, ak_pem = build_quote("33" * 32, GOLDEN, ak_key)
    with pytest.raises(AttestationError) as err:
        verify_quote(
            ak_pub_pem=ak_pem,
            quote_msg=body,
            signature=sig,
            pcr_bin=b"\x00" * len(pcr_bin),
            nonce_hex="33" * 32,
            golden=GoldenPCRPolicy(GOLDEN),
        )
    assert err.value.code == "REJECTED_PCR_DIGEST"


def test_signature_from_other_ak_rejected(ak_key):
    body, sig, pcr_bin, _ = build_quote("44" * 32, GOLDEN, ak_key)
    from cryptography.hazmat.primitives.asymmetric import rsa

    other = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    other_pem = (
        other.public_key()
        .public_bytes(
            __import__(
                "cryptography.hazmat.primitives.serialization", fromlist=["Encoding"]
            ).Encoding.PEM,
            __import__(
                "cryptography.hazmat.primitives.serialization", fromlist=["PublicFormat"]
            ).PublicFormat.SubjectPublicKeyInfo,
        )
        .decode()
    )
    with pytest.raises(AttestationError) as err:
        verify_quote(
            ak_pub_pem=other_pem,
            quote_msg=body,
            signature=sig,
            pcr_bin=pcr_bin,
            nonce_hex="44" * 32,
            golden=GoldenPCRPolicy(GOLDEN),
        )
    assert err.value.code == "REJECTED_BAD_SIGNATURE"


def test_nonce_single_use():
    store = NonceStore(ttl_seconds=60)
    nonce, _ = store.issue("node-1")
    store.consume(nonce, "node-1")
    with pytest.raises(AttestationError) as err:
        store.consume(nonce, "node-1")
    assert err.value.code == "REJECTED_NONCE_REPLAYED"


def test_nonce_expiry():
    clock = [1000.0]
    store = NonceStore(ttl_seconds=10, now=lambda: clock[0])
    nonce, _ = store.issue("node-1")
    clock[0] += 11
    with pytest.raises(AttestationError) as err:
        store.consume(nonce, "node-1")
    assert err.value.code == "REJECTED_NONCE_EXPIRED"


def test_nonce_unknown():
    store = NonceStore()
    with pytest.raises(AttestationError) as err:
        store.consume("deadbeef", "node-1")
    assert err.value.code == "REJECTED_NONCE_UNKNOWN"


def test_nonce_bound_to_node():
    store = NonceStore()
    nonce, _ = store.issue("node-1")
    with pytest.raises(AttestationError) as err:
        store.consume(nonce, "node-2")
    assert err.value.code == "REJECTED_NONCE_NODE_MISMATCH"

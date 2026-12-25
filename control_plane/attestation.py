"""TPM 2.0 measured-boot attestation verification.

The node submits a TPMS_ATTEST quote produced by ``tpm2_quote``, an RSA
signature from its attestation key (AK), and the raw PCR bank. We verify the
signature first, then bind the quote to a single-use nonce, then recompute the
PCR digest and compare PCRs 0, 1, 4 and 7 against the golden policy.
"""

from __future__ import annotations

import hashlib
import json
import secrets
import struct
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

TPM_GENERATED_VALUE = 0xFF544347
TPM_ST_ATTEST_QUOTE = 0x8018
TPM_ALG_SHA256 = 0x000B
TPM_ALG_RSASSA = 0x0014
TPM_ALG_RSAPSS = 0x0016
TPM_PCR_COUNT = 32
REQUIRED_PCRS = (0, 1, 4, 7)


class AttestationError(Exception):
    def __init__(self, code: str, detail: str, extra: dict | None = None):
        super().__init__(f"{code}: {detail}")
        self.code = code
        self.detail = detail
        self.extra = extra or {}


class NonceError(AttestationError):
    pass


class NonceStore:
    """Single-use, expiring, node-bound nonces."""

    def __init__(self, ttl_seconds: int = 120, now: Callable[[], float] = time.time):
        self.ttl_seconds = ttl_seconds
        self._now = now
        self._issued: dict[str, tuple[str, float]] = {}
        self._consumed: dict[str, tuple[str, float]] = {}
        self._lock = threading.Lock()

    def issue(self, node_id: str) -> tuple[str, int]:
        nonce = secrets.token_hex(32)
        expires = self._now() + self.ttl_seconds
        with self._lock:
            self._gc()
            self._issued[nonce] = (node_id, expires)
            self._consumed.pop(nonce, None)
        return nonce, int(expires)

    def consume(self, nonce: str, node_id: str) -> None:
        now = self._now()
        with self._lock:
            if nonce in self._consumed:
                raise NonceError("REJECTED_NONCE_REPLAYED", "nonce was already consumed")
            if nonce not in self._issued:
                raise NonceError("REJECTED_NONCE_UNKNOWN", "nonce was never issued")
            issued_node, expires = self._issued[nonce]
            if issued_node != node_id:
                raise NonceError(
                    "REJECTED_NONCE_NODE_MISMATCH", "nonce was issued to a different node"
                )
            if now > expires:
                del self._issued[nonce]
                raise NonceError("REJECTED_NONCE_EXPIRED", "nonce expired before use")
            del self._issued[nonce]
            self._consumed[nonce] = (node_id, now)

    def _gc(self) -> None:
        cutoff = self._now() - 3600
        self._consumed = {k: v for k, v in self._consumed.items() if v[1] >= cutoff}
        self._issued = {k: v for k, v in self._issued.items() if v[1] >= self._now()}


class _Reader:
    def __init__(self, data: bytes):
        self.data = data
        self.off = 0

    def take(self, n: int) -> bytes:
        if self.off + n > len(self.data):
            raise AttestationError("REJECTED_QUOTE_MALFORMED", "truncated TPMS_ATTEST")
        chunk = self.data[self.off : self.off + n]
        self.off += n
        return chunk

    def u8(self) -> int:
        return self.take(1)[0]

    def u16(self) -> int:
        return struct.unpack(">H", self.take(2))[0]

    def u32(self) -> int:
        return struct.unpack(">I", self.take(4))[0]

    def u64(self) -> int:
        return struct.unpack(">Q", self.take(8))[0]

    def sized(self) -> bytes:
        return self.take(self.u16())


@dataclass(frozen=True)
class Quote:
    extra_data: bytes
    pcr_digest: bytes
    pcrs: dict[int, str]
    selection: dict[int, list[int]]


def parse_quote(attest: bytes) -> Quote:
    r = _Reader(attest)
    magic = r.u32()
    if magic != TPM_GENERATED_VALUE:
        raise AttestationError("REJECTED_QUOTE_MALFORMED", f"bad magic {magic:#x}")
    if r.u16() != TPM_ST_ATTEST_QUOTE:
        raise AttestationError("REJECTED_QUOTE_MALFORMED", "not a TPM quote structure")
    r.sized()  # qualifiedSigner
    extra_data = r.sized()
    r.u64()  # clock
    r.u32()  # resetCount
    r.u32()  # restartCount
    r.u8()  # safe
    r.take(8)  # firmwareVersion
    # TPMU_ATTEST is a union selected by the outer TPM_ST type; there is no
    # second type field before the quote data.

    selection: dict[int, list[int]] = {}
    count = r.u32()
    if count == 0 or count > 16:
        raise AttestationError("REJECTED_PCR_SELECTION", f"invalid selection count {count}")
    for _ in range(count):
        alg = r.u16()
        size = r.u8()
        bitmap = r.take(size)
        indices = [
            (byte_index * 8) + bit
            for byte_index, value in enumerate(bitmap)
            for bit in range(8)
            if value & (1 << bit)
        ]
        selection[alg] = indices
    pcr_digest = r.sized()
    return Quote(extra_data=extra_data, pcr_digest=pcr_digest, pcrs={}, selection=selection)


def _load_ak(ak_pub_pem: str) -> rsa.RSAPublicKey:
    try:
        key = serialization.load_pem_public_key(ak_pub_pem.encode())
    except (ValueError, TypeError) as exc:
        raise AttestationError("REJECTED_AK_MALFORMED", str(exc)) from exc
    if not isinstance(key, rsa.RSAPublicKey):
        raise AttestationError("REJECTED_AK_MALFORMED", "only RSA attestation keys are supported")
    return key


def verify_signature(ak: rsa.RSAPublicKey, attest: bytes, signature: bytes) -> None:
    if len(signature) < 6:
        raise AttestationError("REJECTED_BAD_SIGNATURE", "signature blob too short")
    alg, hash_alg, sig_len = struct.unpack(">HHH", signature[:6])
    sig = signature[6 : 6 + sig_len]
    if len(sig) != sig_len:
        raise AttestationError("REJECTED_BAD_SIGNATURE", "truncated RSA signature")
    if hash_alg != TPM_ALG_SHA256:
        raise AttestationError("REJECTED_BAD_SIGNATURE", f"unsupported hash alg {hash_alg:#x}")
    try:
        if alg == TPM_ALG_RSASSA:
            ak.verify(sig, attest, padding.PKCS1v15(), hashes.SHA256())
        elif alg == TPM_ALG_RSAPSS:
            ak.verify(
                sig,
                attest,
                padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32),
                hashes.SHA256(),
            )
        else:
            raise AttestationError("REJECTED_BAD_SIGNATURE", f"unsupported sig alg {alg:#x}")
    except InvalidSignature as exc:
        raise AttestationError("REJECTED_BAD_SIGNATURE", "AK signature did not verify") from exc


class GoldenPCRPolicy:
    def __init__(self, values: dict[str, str]):
        missing = [str(p) for p in REQUIRED_PCRS if str(p) not in values]
        if missing:
            raise ValueError(f"golden PCR policy is missing {missing}")
        self.values = {int(k): v.lower() for k, v in values.items()}

    @classmethod
    def load(cls, path: Path) -> GoldenPCRPolicy:
        return cls(json.loads(Path(path).read_text()))

    def expected(self, pcr: int) -> str:
        return self.values[pcr]


class AttestationKeyRegistry:
    """Which attestation key belongs to which node.

    A quote only proves that *some* key signed it. Software can hold a key too, and it can
    replay a boot log to reach the expected PCR values. The registry holds the key that the
    platform reports for each machine, so only that machine's TPM can enroll as the node.
    """

    def __init__(self, keys: dict[str, str]):
        self.fingerprints = {node: key_fingerprint(_load_ak(pem)) for node, pem in keys.items()}

    @classmethod
    def load(cls, path: Path) -> AttestationKeyRegistry:
        return cls(json.loads(Path(path).read_text()))

    def check(self, node_id: str, fingerprint: str) -> None:
        if node_id not in self.fingerprints:
            raise AttestationError("REJECTED_NODE_UNKNOWN", "no attestation key is registered")
        if self.fingerprints[node_id] != fingerprint:
            raise AttestationError(
                "REJECTED_AK_UNKNOWN", "the quote was not signed by this node's registered TPM key"
            )


def key_fingerprint(key: rsa.RSAPublicKey) -> str:
    der = key.public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    return hashlib.sha256(der).hexdigest()


def pcr_digest(pcr_bin: bytes) -> str:
    return hashlib.sha256(pcr_bin).hexdigest()


def verify_quote(
    *,
    ak_pub_pem: str,
    quote_msg: bytes,
    signature: bytes,
    pcr_bin: bytes,
    nonce_hex: str,
    golden: GoldenPCRPolicy,
) -> dict:
    ak = _load_ak(ak_pub_pem)
    verify_signature(ak, quote_msg, signature)
    quote = parse_quote(quote_msg)

    try:
        expected_nonce = bytes.fromhex(nonce_hex)
    except ValueError as exc:
        raise AttestationError("REJECTED_NONCE_MALFORMED", "nonce is not hex") from exc
    if quote.extra_data != expected_nonce:
        raise AttestationError(
            "REJECTED_NONCE_MISMATCH", "quote extraData does not match the issued nonce"
        )

    indices = quote.selection.get(TPM_ALG_SHA256)
    if indices is None or sorted(indices) != sorted(REQUIRED_PCRS):
        raise AttestationError(
            "REJECTED_PCR_SELECTION",
            f"quote must select PCRs {list(REQUIRED_PCRS)} with SHA-256, got {quote.selection}",
        )

    if len(pcr_bin) != 32 * len(indices):
        raise AttestationError(
            "REJECTED_PCR_DIGEST", f"PCR bank is {len(pcr_bin)} bytes, expected {32 * len(indices)}"
        )
    pcrs = {
        index: pcr_bin[offset * 32 : (offset + 1) * 32].hex()
        for offset, index in enumerate(indices)
    }
    computed = hashlib.sha256(pcr_bin).digest()
    if computed != quote.pcr_digest:
        raise AttestationError(
            "REJECTED_PCR_DIGEST",
            "SHA-256 over the submitted PCR bank does not match the signed quote digest",
        )

    mismatches = {
        str(index): {"expected": golden.expected(index), "actual": pcrs[index]}
        for index in REQUIRED_PCRS
        if pcrs[index] != golden.expected(index)
    }
    if mismatches:
        raise AttestationError(
            "REJECTED_PCR_MISMATCH",
            "measured boot PCRs do not match the golden policy",
            extra={"mismatches": mismatches},
        )

    return {
        "pcr_digest": computed.hex(),
        "pcrs": pcrs,
        "ak_fingerprint": key_fingerprint(ak),
    }


def certificate_uri_node_id(cert: x509.Certificate) -> str | None:
    """Extract trustfleet://fleet/<node> from a certificate URI SAN."""
    try:
        san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    except x509.ExtensionNotFound:
        return None
    for uri in san.get_values_for_type(x509.UniformResourceIdentifier):
        prefix = "trustfleet://fleet/"
        if uri.startswith(prefix):
            node = uri[len(prefix) :]
            if node and "/" not in node:
                return node
    return None

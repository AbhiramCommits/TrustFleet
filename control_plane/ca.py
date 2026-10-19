"""Internal x509 certificate authority with an issuance policy.

The CA signs only leaf certificates whose CSR identity matches the node that
just passed TPM attestation. Every issuance and revocation lands in SQLite.
"""

from __future__ import annotations

import hashlib
import json
import logging
import secrets
import shutil
import sqlite3
import subprocess
import threading
import time
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

logger = logging.getLogger("trustfleet.ca")

URI_PREFIX = "trustfleet://fleet/"


class PolicyError(Exception):
    """A CSR or revocation request violated CA policy."""

    def __init__(self, code: str, detail: str):
        super().__init__(f"{code}: {detail}")
        self.code = code
        self.detail = detail


@dataclass(frozen=True)
class IssuedCertificate:
    certificate_pem: str
    chain_pem: str
    serial: str
    not_after: int
    node_id: str


class CertificateAuthority:
    def __init__(
        self,
        online_dir: Path,
        root_cert: Path | None = None,
        db_path: Path | None = None,
        leaf_lifetime_hours: int = 24,
        crl_path: Path | None = None,
    ):
        self.online_dir = Path(online_dir)
        self.intermediate_cert = x509.load_pem_x509_certificate(
            (self.online_dir / "intermediate.crt").read_bytes()
        )
        self.intermediate_key = serialization.load_pem_private_key(
            (self.online_dir / "intermediate.key").read_bytes(), password=None
        )
        self.root_cert = x509.load_pem_x509_certificate(
            (Path(root_cert) if root_cert else self.online_dir / "root.crt").read_bytes()
        )
        self.leaf_lifetime_hours = leaf_lifetime_hours
        self.db_path = Path(db_path or self.online_dir / "ledger.sqlite3")
        self.crl_path = Path(crl_path or self.online_dir / "crl.pem")
        self._lock = threading.Lock()
        self._init_db()

    # ------------------------------------------------------------------ db
    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path, timeout=30)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_db(self) -> None:
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        with self._connect() as conn:
            conn.execute("PRAGMA journal_mode=WAL")
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS certificates (
                    serial TEXT PRIMARY KEY,
                    node_id TEXT NOT NULL,
                    csr_sha256 TEXT NOT NULL,
                    issued_at INTEGER NOT NULL,
                    not_after INTEGER NOT NULL,
                    revoked INTEGER NOT NULL DEFAULT 0,
                    revoked_at INTEGER,
                    reason TEXT,
                    pcr_digest TEXT,
                    ak_fingerprint TEXT
                );
                CREATE TABLE IF NOT EXISTS audit (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ts INTEGER NOT NULL,
                    node_id TEXT,
                    serial TEXT,
                    event TEXT NOT NULL,
                    outcome TEXT NOT NULL,
                    detail TEXT
                );
                CREATE INDEX IF NOT EXISTS idx_certificates_node ON certificates(node_id);
                """
            )

    def log_decision(
        self,
        event: str,
        outcome: str,
        node_id: str | None = None,
        serial: str | None = None,
        detail: dict | None = None,
    ) -> None:
        payload = {"event": event, "outcome": outcome, "node_id": node_id, "serial": serial}
        if detail:
            payload.update(detail)
        logger.info(json.dumps(payload, sort_keys=True))
        with self._lock, self._connect() as conn:
            conn.execute(
                "INSERT INTO audit (ts, node_id, serial, event, outcome, detail) VALUES (?,?,?,?,?,?)",
                (
                    int(time.time()),
                    node_id,
                    serial,
                    event,
                    outcome,
                    json.dumps(detail or {}, sort_keys=True),
                ),
            )

    # ---------------------------------------------------------- ca material
    def chain_pem(self) -> str:
        return (
            self.intermediate_cert.public_bytes(serialization.Encoding.PEM)
            + self.root_cert.public_bytes(serialization.Encoding.PEM)
        ).decode()

    def ca_certificate(self) -> x509.Certificate:
        return self.intermediate_cert

    def _check_csr_policy(self, csr: x509.CertificateSigningRequest, node_id: str) -> None:
        if not csr.is_signature_valid:
            raise PolicyError("REJECTED_CSR_BAD_SIGNATURE", "CSR signature is invalid")

        common_names = csr.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
        if len(common_names) != 1 or common_names[0].value != node_id:
            raise PolicyError(
                "REJECTED_CSR_CN_MISMATCH",
                f"CSR CN must equal attesting node id {node_id!r}",
            )

        try:
            san = csr.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        except x509.ExtensionNotFound as exc:
            raise PolicyError(
                "REJECTED_CSR_SAN_MISMATCH", "CSR must carry the fleet URI SAN"
            ) from exc
        uris = san.get_values_for_type(x509.UniformResourceIdentifier)
        expected = f"{URI_PREFIX}{node_id}"
        if uris != [expected]:
            raise PolicyError(
                "REJECTED_CSR_SAN_MISMATCH",
                f"CSR URI SAN must be exactly [{expected}], got {uris}",
            )

        try:
            basic = csr.extensions.get_extension_for_class(x509.BasicConstraints).value
            if basic.ca:
                raise PolicyError(
                    "REJECTED_CSR_CA_TRUE", "CSR requests CA:TRUE; leaf issuance only"
                )
        except x509.ExtensionNotFound:
            pass

        public_key = csr.public_key()
        if isinstance(public_key, rsa.RSAPublicKey):
            if public_key.key_size < 3072:
                raise PolicyError(
                    "REJECTED_CSR_WEAK_KEY",
                    f"RSA {public_key.key_size} bits is below the 3072-bit minimum",
                )
        elif isinstance(public_key, ec.EllipticCurvePublicKey):
            if public_key.curve.name not in {"secp256r1", "secp384r1"}:
                raise PolicyError(
                    "REJECTED_CSR_WEAK_KEY",
                    f"EC curve {public_key.curve.name} is not on the allowlist",
                )
        else:
            raise PolicyError(
                "REJECTED_CSR_WEAK_KEY", f"unsupported key type {type(public_key).__name__}"
            )

    def issue(
        self,
        csr_pem: str,
        node_id: str,
        pcr_digest: str = "",
        ak_fingerprint: str = "",
    ) -> IssuedCertificate:
        try:
            csr = x509.load_pem_x509_csr(csr_pem.encode())
        except ValueError as exc:
            raise PolicyError("REJECTED_CSR_MALFORMED", str(exc)) from exc

        self._check_csr_policy(csr, node_id)

        now = datetime.now(UTC)
        serial_int = x509.random_serial_number()
        serial = format(serial_int, "X")
        subject = x509.Name(
            [
                x509.NameAttribute(NameOID.ORGANIZATION_NAME, "TrustFleet Fleet"),
                x509.NameAttribute(NameOID.COMMON_NAME, node_id),
            ]
        )
        public_key = csr.public_key()
        builder = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(self.intermediate_cert.subject)
            .public_key(public_key)
            .serial_number(serial_int)
            .not_valid_before(now - timedelta(minutes=5))
            .not_valid_after(now + timedelta(hours=self.leaf_lifetime_hours))
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(
                x509.KeyUsage(
                    digital_signature=True,
                    content_commitment=False,
                    key_encipherment=True,
                    data_encipherment=False,
                    key_agreement=False,
                    key_cert_sign=False,
                    crl_sign=False,
                    encipher_only=False,
                    decipher_only=False,
                ),
                critical=True,
            )
            .add_extension(
                x509.ExtendedKeyUsage(
                    [ExtendedKeyUsageOID.CLIENT_AUTH, ExtendedKeyUsageOID.SERVER_AUTH]
                ),
                critical=False,
            )
            .add_extension(
                x509.SubjectAlternativeName(
                    [
                        x509.UniformResourceIdentifier(f"{URI_PREFIX}{node_id}"),
                        x509.DNSName(f"{node_id}.fleet.local"),
                    ]
                ),
                critical=False,
            )
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(public_key), critical=False)
            .add_extension(
                x509.AuthorityKeyIdentifier.from_issuer_public_key(
                    self.intermediate_cert.public_key()
                ),
                critical=False,
            )
        )
        certificate = builder.sign(self.intermediate_key, hashes.SHA256())
        cert_pem = certificate.public_bytes(serialization.Encoding.PEM).decode()
        not_after = int(certificate.not_valid_after_utc.timestamp())
        csr_sha = hashlib.sha256(csr_pem.encode()).hexdigest()

        with self._lock, self._connect() as conn:
            conn.execute(
                """INSERT INTO certificates
                   (serial, node_id, csr_sha256, issued_at, not_after, pcr_digest, ak_fingerprint)
                   VALUES (?,?,?,?,?,?,?)""",
                (
                    serial,
                    node_id,
                    csr_sha,
                    int(now.timestamp()),
                    not_after,
                    pcr_digest,
                    ak_fingerprint,
                ),
            )

        self.log_decision("enroll", "ISSUED", node_id=node_id, serial=serial)
        return IssuedCertificate(
            certificate_pem=cert_pem,
            chain_pem=self.chain_pem(),
            serial=serial,
            not_after=not_after,
            node_id=node_id,
        )

    # ------------------------------------------------------------ lifecycle
    def get_certificate(self, serial: str) -> dict | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM certificates WHERE serial = ?", (serial.upper(),)
            ).fetchone()
        return dict(row) if row else None

    def list_certificates(self) -> list[dict]:
        with self._connect() as conn:
            rows = conn.execute("SELECT * FROM certificates ORDER BY issued_at DESC").fetchall()
        return [dict(row) for row in rows]

    def is_revoked(self, serial: str) -> bool:
        row = self.get_certificate(serial)
        return bool(row and row["revoked"])

    def revoke(self, serial: str, reason: str = "unspecified") -> dict:
        serial = serial.upper()
        row = self.get_certificate(serial)
        if row is None:
            raise PolicyError("UNKNOWN_SERIAL", f"serial {serial} is not in the ledger")
        now = int(time.time())
        with self._lock, self._connect() as conn:
            conn.execute(
                "UPDATE certificates SET revoked = 1, revoked_at = ?, reason = ? WHERE serial = ?",
                (now, reason, serial),
            )
        self.generate_crl()
        self.log_decision(
            "revoke", "REVOKED", node_id=row["node_id"], serial=serial, detail={"reason": reason}
        )
        return {"serial": serial, "revoked_at": now, "reason": reason}

    # ------------------------------------------------------------------ crl
    def generate_crl(self) -> str:
        now = datetime.now(UTC)
        builder = (
            x509.CertificateRevocationListBuilder()
            .issuer_name(self.intermediate_cert.subject)
            .last_update(now - timedelta(minutes=1))
            .next_update(now + timedelta(days=7))
        )
        reasons = {
            "key_compromise": x509.ReasonFlags.key_compromise,
            "ca_compromise": x509.ReasonFlags.ca_compromise,
            "affiliation_changed": x509.ReasonFlags.affiliation_changed,
            "superseded": x509.ReasonFlags.superseded,
            "cessation_of_operation": x509.ReasonFlags.cessation_of_operation,
            "unspecified": x509.ReasonFlags.unspecified,
        }
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT serial, revoked_at, reason FROM certificates WHERE revoked = 1"
            ).fetchall()
            crl_number = conn.execute(
                "SELECT COUNT(*) FROM certificates WHERE revoked = 1"
            ).fetchone()[0]
        for row in rows:
            revoked = (
                x509.RevokedCertificateBuilder()
                .serial_number(int(row["serial"], 16))
                .revocation_date(datetime.fromtimestamp(row["revoked_at"] or time.time(), UTC))
                .add_extension(
                    x509.CRLReason(
                        reasons.get(row["reason"] or "unspecified", x509.ReasonFlags.unspecified)
                    ),
                    critical=False,
                )
                .build()
            )
            builder = builder.add_revoked_certificate(revoked)
        builder = builder.add_extension(x509.CRLNumber(crl_number + 1), critical=False)
        crl = builder.sign(self.intermediate_key, hashes.SHA256())
        pem = crl.public_bytes(serialization.Encoding.PEM)
        tmp = self.crl_path.with_suffix(".pem.tmp")
        tmp.write_bytes(pem)
        tmp.replace(self.crl_path)

        # FreeRADIUS loads CRLs from a hashed ca_path directory and reloads it
        # every five seconds. Keep that directory in sync with the CRL.
        ca_dir = self.online_dir / "ca"
        ca_dir.mkdir(exist_ok=True)
        root_src = self.online_dir / "root.crt"
        intermediate_src = self.online_dir / "intermediate.crt"
        if root_src.exists():
            shutil.copyfile(root_src, ca_dir / "root.crt")
        if intermediate_src.exists():
            shutil.copyfile(intermediate_src, ca_dir / "intermediate.crt")
        shutil.copyfile(self.crl_path, ca_dir / "crl.pem")
        for path in (ca_dir / "root.crt", ca_dir / "crl.pem"):
            path.chmod(0o644)
        subprocess.run(["openssl", "rehash", str(ca_dir)], check=False, capture_output=True)
        return pem.decode()

    def read_crl_pem(self) -> str:
        if not self.crl_path.exists():
            return self.generate_crl()
        return self.crl_path.read_text()

    def create_random_serial(self) -> str:
        return secrets.token_hex(16)

"""Operator revocation helpers and client-certificate extraction."""

from __future__ import annotations

from datetime import UTC, datetime
from urllib.parse import unquote

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from fastapi import HTTPException, Request

from .attestation import certificate_uri_node_id
from .ca import CertificateAuthority, PolicyError


def load_client_certificate(request: Request) -> x509.Certificate:
    """Read the PEM forwarded by the TLS edge (nginx) after client-auth."""
    encoded = request.headers.get("x-client-cert")
    if not encoded:
        raise HTTPException(
            status_code=401,
            detail={
                "error_code": "CLIENT_CERT_REQUIRED",
                "detail": "mTLS client certificate required",
            },
        )
    pem = unquote(encoded).encode()
    try:
        return x509.load_pem_x509_certificate(pem)
    except ValueError as exc:
        raise HTTPException(
            status_code=401,
            detail={"error_code": "CLIENT_CERT_INVALID", "detail": str(exc)},
        ) from exc


def authenticated_node(request: Request, ca: CertificateAuthority) -> tuple[str, str]:
    cert = load_client_certificate(request)
    # The TLS edge checks both of these too. The app repeats them because the
    # certificate reaches it in a header, which anyone who can reach the app
    # directly could write.
    try:
        cert.verify_directly_issued_by(ca.ca_certificate())
    except (InvalidSignature, TypeError, ValueError) as exc:
        raise HTTPException(
            status_code=403,
            detail={
                "error_code": "REJECTED_UNTRUSTED_ISSUER",
                "detail": "client certificate was not issued by this CA",
            },
        ) from exc
    if not cert.not_valid_before_utc <= datetime.now(UTC) < cert.not_valid_after_utc:
        raise HTTPException(
            status_code=403,
            detail={
                "error_code": "REJECTED_EXPIRED",
                "detail": f"certificate expired at {cert.not_valid_after_utc.isoformat()}",
            },
        )
    node_id = certificate_uri_node_id(cert)
    if not node_id:
        raise HTTPException(
            status_code=403,
            detail={
                "error_code": "REJECTED_NO_NODE_SAN",
                "detail": "client certificate has no trustfleet://fleet/<node> URI SAN",
            },
        )
    serial = format(cert.serial_number, "X")
    record = ca.get_certificate(serial)
    if record is None:
        raise HTTPException(
            status_code=403,
            detail={
                "error_code": "REJECTED_UNKNOWN_SERIAL",
                "detail": f"serial {serial} is not in the TrustFleet ledger",
            },
        )
    if record["revoked"]:
        raise HTTPException(
            status_code=403,
            detail={
                "error_code": "REJECTED_REVOKED",
                "detail": f"serial {serial} is revoked",
                "serial": serial,
            },
        )
    if record["node_id"] != node_id:
        raise HTTPException(
            status_code=403,
            detail={
                "error_code": "REJECTED_IDENTITY_MISMATCH",
                "detail": "certificate SAN does not match the ledger entry",
            },
        )
    return node_id, serial


def revoke(ca: CertificateAuthority, serial: str, reason: str) -> dict:
    try:
        return ca.revoke(serial, reason)
    except PolicyError as exc:
        raise HTTPException(
            status_code=404, detail={"error_code": exc.code, "detail": exc.detail}
        ) from exc

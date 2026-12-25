"""TrustFleet control plane API.

Enrollment is unauthenticated at the TLS layer but gated by a single-use nonce
plus a TPM2 measured-boot quote. Agent endpoints require mTLS; nginx verifies
the client chain and forwards the PEM, and this app re-parses the URI SAN,
checks the serial against the ledger, and rejects revoked certificates.
"""

from __future__ import annotations

import base64
import json
import logging
import time
from contextlib import asynccontextmanager

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse, Response
from starlette.middleware.sessions import SessionMiddleware

from .attestation import (
    AttestationError,
    AttestationKeyRegistry,
    GoldenPCRPolicy,
    NonceStore,
    verify_quote,
)
from .ca import CertificateAuthority, PolicyError
from .dashboard import router as dashboard_router
from .models import (
    EnrollRequest,
    EnrollResponse,
    HeartbeatRequest,
    NonceRequest,
    NonceResponse,
    RevokeRequest,
)
from .revocation import authenticated_node, revoke
from .settings import Settings
from .settings import settings as default_settings

logger = logging.getLogger("trustfleet.api")


def _b64(value: str, field: str) -> bytes:
    try:
        return base64.b64decode(value, validate=True)
    except (ValueError, TypeError) as exc:
        raise AttestationError("REJECTED_QUOTE_MALFORMED", f"{field} is not valid base64") from exc


def _rejection(exc: AttestationError | PolicyError, ca: CertificateAuthority, node_id: str | None):
    detail = {"error_code": exc.code, "detail": exc.detail}
    if getattr(exc, "extra", None):
        detail.update(exc.extra)
    ca.log_decision("enroll", "REJECTED", node_id=node_id, detail=detail)
    return JSONResponse(status_code=403, content=detail)


def create_app(
    settings: Settings | None = None,
    ca: CertificateAuthority | None = None,
    nonce_store: NonceStore | None = None,
) -> FastAPI:
    cfg = settings or default_settings

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        if app.state.ca is None:
            app.state.ca = CertificateAuthority(
                online_dir=cfg.state_dir,
                db_path=cfg.db_path,
                leaf_lifetime_hours=cfg.leaf_lifetime_hours,
            )
            app.state.ca.generate_crl()
        if app.state.golden is None:
            app.state.golden = GoldenPCRPolicy.load(cfg.golden_pcrs)
        if cfg.ak_registry is not None:
            app.state.ak_registry = AttestationKeyRegistry.load(cfg.ak_registry)
        yield

    app = FastAPI(title="TrustFleet Control Plane", version="1.0.0", lifespan=lifespan)
    app.add_middleware(
        SessionMiddleware,
        secret_key=cfg.session_secret,
        same_site="lax",
        https_only=False,
    )
    app.include_router(dashboard_router)
    app.state.settings = cfg
    app.state.ca = ca
    app.state.golden = None
    app.state.ak_registry = None
    app.state.nonces = nonce_store or NonceStore(ttl_seconds=cfg.nonce_ttl_seconds)

    @app.get("/healthz")
    def healthz() -> dict[str, str]:
        return {"status": "ok"}

    @app.get("/readyz")
    def readyz(request: Request) -> dict[str, str]:
        return {
            "status": "ready" if request.app.state.ca is not None else "initializing",
            "ca": "loaded" if request.app.state.ca is not None else "missing",
        }

    @app.post("/v1/nonce", response_model=NonceResponse)
    def nonce(payload: NonceRequest, request: Request) -> NonceResponse:
        value, expires = request.app.state.nonces.issue(payload.node_id)
        logger.info(json.dumps({"event": "nonce", "outcome": "ISSUED", "node_id": payload.node_id}))
        return NonceResponse(nonce=value, expires_at=expires)

    @app.post("/v1/enroll", response_model=EnrollResponse)
    def enroll(payload: EnrollRequest, request: Request):
        ca: CertificateAuthority = request.app.state.ca
        if ca is None:
            raise HTTPException(status_code=503, detail={"error_code": "CA_NOT_READY"})
        try:
            request.app.state.nonces.consume(payload.nonce, payload.node_id)
        except AttestationError as exc:
            return _rejection(exc, ca, payload.node_id)

        golden: GoldenPCRPolicy = request.app.state.golden
        verify_started = time.perf_counter()
        try:
            attestation = verify_quote(
                ak_pub_pem=payload.ak_pub_pem,
                quote_msg=_b64(payload.quote_msg_b64, "quote_msg"),
                signature=_b64(payload.quote_sig_b64, "quote_sig"),
                pcr_bin=_b64(payload.pcr_bin_b64, "pcr_bin"),
                nonce_hex=payload.nonce,
                golden=golden,
            )
            if request.app.state.ak_registry is not None:
                request.app.state.ak_registry.check(payload.node_id, attestation["ak_fingerprint"])
        except AttestationError as exc:
            return _rejection(exc, ca, payload.node_id)

        verify_ms = (time.perf_counter() - verify_started) * 1000
        sign_started = time.perf_counter()
        try:
            issued = ca.issue(
                payload.csr_pem,
                payload.node_id,
                pcr_digest=attestation["pcr_digest"],
                ak_fingerprint=attestation["ak_fingerprint"],
            )
        except PolicyError as exc:
            return _rejection(exc, ca, payload.node_id)

        sign_ms = (time.perf_counter() - sign_started) * 1000
        ca.log_decision(
            "attestation",
            "PASSED",
            node_id=payload.node_id,
            serial=issued.serial,
            detail={
                "pcr_digest": attestation["pcr_digest"],
                "ak_fingerprint": attestation["ak_fingerprint"],
            },
        )
        return EnrollResponse(
            certificate_pem=issued.certificate_pem,
            chain_pem=issued.chain_pem,
            serial=issued.serial,
            not_after=issued.not_after,
            timings={"quote_verify_ms": verify_ms, "csr_sign_ms": sign_ms},
        )

    @app.get("/v1/crl")
    def crl(request: Request) -> Response:
        ca: CertificateAuthority = request.app.state.ca
        if ca is None:
            raise HTTPException(status_code=503, detail={"error_code": "CA_NOT_READY"})
        return Response(content=ca.read_crl_pem(), media_type="application/pkix-crl")

    @app.post("/v1/revoke")
    def revoke_endpoint(payload: RevokeRequest, request: Request):
        token = request.headers.get("x-operator-token", "")
        if token != request.app.state.settings.operator_token:
            raise HTTPException(
                status_code=401,
                detail={"error_code": "OPERATOR_AUTH_REQUIRED", "detail": "invalid operator token"},
            )
        result = revoke(request.app.state.ca, payload.serial, payload.reason)
        return {**result, "crl": request.app.state.settings.crl_url}

    @app.post("/v1/agent/heartbeat")
    def heartbeat(payload: HeartbeatRequest, request: Request) -> dict:
        ca: CertificateAuthority = request.app.state.ca
        if ca is None:
            raise HTTPException(status_code=503, detail={"error_code": "CA_NOT_READY"})
        node_id, serial = authenticated_node(request, ca)
        if payload.node_id != node_id:
            ca.log_decision(
                "heartbeat",
                "REJECTED",
                node_id=payload.node_id,
                serial=serial,
                detail={"error_code": "REJECTED_IDENTITY_MISMATCH"},
            )
            raise HTTPException(
                status_code=403,
                detail={
                    "error_code": "REJECTED_IDENTITY_MISMATCH",
                    "detail": "body node_id does not match the certificate URI SAN",
                },
            )
        if payload.cert_serial.upper() != serial:
            raise HTTPException(
                status_code=403,
                detail={
                    "error_code": "REJECTED_SERIAL_MISMATCH",
                    "detail": "body cert_serial does not match the presented certificate",
                },
            )
        ca.log_decision(
            "heartbeat",
            "ACCEPTED",
            node_id=node_id,
            serial=serial,
            detail={"pcr_digest": payload.pcr_digest},
        )
        return {
            "status": "ok",
            "node_id": node_id,
            "serial": serial,
            "server_time": int(time.time()),
        }

    return app


app = create_app()

"""Operator dashboard protected by OIDC authorization-code + PKCE."""

from __future__ import annotations

import html
import secrets
import time
import xml.etree.ElementTree as ET
from datetime import UTC, datetime

from fastapi import APIRouter, Form, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse

from .ca import CertificateAuthority
from .oidc import (
    authorization_url,
    exchange_code,
    fetch_jwks,
    fetch_saml_metadata,
    fetch_userinfo,
    pkce_pair,
    verify_id_token,
)

router = APIRouter()

CSS = """
body{font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',sans-serif;margin:2rem;color:#111;}
h1{font-size:1.4rem;} table{border-collapse:collapse;width:100%;}
th,td{text-align:left;padding:.55rem .7rem;border-bottom:1px solid #ddd;font-size:.9rem;}
th{background:#f4f6f8;} .ok{color:#0a6b2d;font-weight:600;} .bad{color:#a11212;font-weight:600;}
button{background:#a11212;color:#fff;border:0;padding:.35rem .7rem;border-radius:4px;cursor:pointer;}
code{font-size:.8rem;} .meta{color:#555;font-size:.85rem;}
"""


def _require_operator(request: Request) -> str:
    user = request.session.get("user")
    if not user:
        raise HTTPException(status_code=401, detail={"error_code": "SSO_REQUIRED"})
    return user


def _render(request: Request, user: str, ca: CertificateAuthority) -> HTMLResponse:
    rows = []
    now = int(time.time())
    for cert in ca.list_certificates():
        revoked = bool(cert["revoked"])
        status = '<span class="bad">revoked</span>' if revoked else '<span class="ok">valid</span>'
        attested = "yes" if cert.get("pcr_digest") else "no"
        expiry = datetime.fromtimestamp(cert["not_after"], UTC).strftime("%Y-%m-%d %H:%M UTC")
        expired = cert["not_after"] < now
        if expired and not revoked:
            status = '<span class="bad">expired</span>'
        action = ""
        if not revoked:
            action = f"""
              <form method="post" action="/dashboard/revoke">
                <input type="hidden" name="csrf" value="{html.escape(request.session.get('csrf', ''))}">
                <input type="hidden" name="serial" value="{html.escape(cert['serial'])}">
                <button type="submit">revoke</button>
              </form>"""
        rows.append(
            "<tr>"
            f"<td>{html.escape(cert['node_id'])}</td>"
            f"<td><code>{html.escape(cert['serial'])}</code></td>"
            f"<td>{expiry}</td>"
            f"<td>{status}</td>"
            f"<td>{attested}</td>"
            f"<td>{action}</td>"
            "</tr>"
        )
    body = f"""<!doctype html>
<html><head><meta charset="utf-8"><title>TrustFleet dashboard</title><style>{CSS}</style></head>
<body>
<h1>TrustFleet fleet</h1>
<p class="meta">Signed in as <strong>{html.escape(user)}</strong> via OIDC.
Certificates exist only after a valid measured-boot quote matched the golden PCR policy.</p>
<p class="meta"><a href="/dashboard/logout">sign out</a> · <a href="/saml/metadata">SAML metadata path</a></p>
<table>
<thead><tr><th>Node</th><th>Serial</th><th>Expiry</th><th>Certificate</th><th>Attested</th><th>Action</th></tr></thead>
<tbody>{''.join(rows) or '<tr><td colspan="6">No certificates issued yet.</td></tr>'}</tbody>
</table>
</body></html>"""
    return HTMLResponse(body)


@router.get("/dashboard")
def dashboard(request: Request):
    cfg = request.app.state.settings
    user = request.session.get("user")
    if user:
        return _render(request, user, request.app.state.ca)
    verifier, challenge = pkce_pair()
    state = secrets.token_urlsafe(24)
    nonce = secrets.token_urlsafe(24)
    request.session.update({"oidc_state": state, "oidc_verifier": verifier, "oidc_nonce": nonce})
    url = authorization_url(
        cfg.oidc_public_issuer,
        cfg.oidc_client_id,
        cfg.oidc_redirect_uri,
        state,
        challenge,
        nonce,
    )
    return RedirectResponse(url, status_code=302)


@router.get("/dashboard/callback")
def dashboard_callback(request: Request, code: str | None = None, state: str | None = None):
    cfg = request.app.state.settings
    if not code or not state:
        raise HTTPException(status_code=400, detail={"error_code": "OIDC_MISSING_CODE"})
    if state != request.session.get("oidc_state"):
        raise HTTPException(status_code=400, detail={"error_code": "OIDC_STATE_MISMATCH"})
    verifier = request.session.get("oidc_verifier", "")
    nonce = request.session.get("oidc_nonce", "")
    try:
        tokens = exchange_code(
            cfg.oidc_issuer, code, verifier, cfg.oidc_client_id, cfg.oidc_redirect_uri
        )
        jwks = fetch_jwks(cfg.oidc_issuer)
        claims = verify_id_token(
            tokens["id_token"], jwks, cfg.oidc_public_issuer, cfg.oidc_client_id, nonce
        )
        userinfo = fetch_userinfo(cfg.oidc_issuer, tokens["access_token"])
    except Exception as exc:  # noqa: BLE001 - surface a safe error to the operator
        raise HTTPException(
            status_code=502,
            detail={"error_code": "OIDC_EXCHANGE_FAILED", "detail": str(exc)},
        ) from exc
    user = (
        userinfo.get("preferred_username")
        or userinfo.get("email")
        or claims.get("preferred_username")
        or claims.get("sub")
        or "operator"
    )
    request.session.clear()
    request.session.update({"user": user, "csrf": secrets.token_urlsafe(24)})
    return RedirectResponse("/dashboard", status_code=302)


@router.post("/dashboard/revoke")
def dashboard_revoke(request: Request, serial: str = Form(...), csrf: str = Form(...)):
    user = _require_operator(request)
    if csrf != request.session.get("csrf"):
        raise HTTPException(status_code=403, detail={"error_code": "CSRF_MISMATCH"})
    request.app.state.ca.revoke(serial, "operator_dashboard")
    request.app.state.ca.log_decision("dashboard_revoke", "REVOKED", node_id=user, serial=serial)
    return RedirectResponse("/dashboard", status_code=303)


@router.get("/dashboard/logout")
def dashboard_logout(request: Request):
    request.session.clear()
    return RedirectResponse("/dashboard", status_code=302)


@router.get("/saml/metadata")
def saml_metadata(request: Request):
    cfg = request.app.state.settings
    try:
        xml = fetch_saml_metadata(cfg.oidc_issuer)
        root = ET.fromstring(xml)
    except Exception as exc:  # noqa: BLE001
        raise HTTPException(
            status_code=502,
            detail={"error_code": "SAML_METADATA_UNAVAILABLE", "detail": str(exc)},
        ) from exc
    ns = {"md": "urn:oasis:names:tc:SAML:2.0:metadata"}
    sso = [
        element.get("Location")
        for element in root.findall(".//md:SingleSignOnService", ns)
        if element.get("Location")
    ]
    return JSONResponse(
        {
            "entity_id": root.get("entityID"),
            "sso_services": sso,
            "assertion_consumer_configured": "http://localhost:8000/saml/acs",
            "metadata_bytes": len(xml),
            "note": "Keycloak SAML descriptor fetched and parsed over the live IdP.",
        }
    )

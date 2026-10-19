"""Minimal, auditable OIDC authorization-code + PKCE client helpers."""

from __future__ import annotations

import base64
import hashlib
import secrets
from urllib.parse import urlencode

import httpx
from authlib.jose import JsonWebKey, jwt


def pkce_pair() -> tuple[str, str]:
    verifier = secrets.token_urlsafe(64)
    challenge = (
        base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
    )
    return verifier, challenge


def authorization_url(
    issuer: str,
    client_id: str,
    redirect_uri: str,
    state: str,
    challenge: str,
    nonce: str,
) -> str:
    query = urlencode(
        {
            "response_type": "code",
            "client_id": client_id,
            "redirect_uri": redirect_uri,
            "scope": "openid profile email",
            "state": state,
            "nonce": nonce,
            "code_challenge": challenge,
            "code_challenge_method": "S256",
        }
    )
    return f"{issuer.rstrip('/')}/protocol/openid-connect/auth?{query}"


def exchange_code(
    issuer: str,
    code: str,
    verifier: str,
    client_id: str,
    redirect_uri: str,
) -> dict:
    response = httpx.post(
        f"{issuer.rstrip('/')}/protocol/openid-connect/token",
        data={
            "grant_type": "authorization_code",
            "client_id": client_id,
            "code": code,
            "redirect_uri": redirect_uri,
            "code_verifier": verifier,
        },
        timeout=15,
    )
    response.raise_for_status()
    return response.json()


def fetch_jwks(issuer: str) -> dict:
    response = httpx.get(f"{issuer.rstrip('/')}/protocol/openid-connect/certs", timeout=15)
    response.raise_for_status()
    return response.json()


def verify_id_token(token: str, jwks: dict, issuer: str, client_id: str, nonce: str) -> dict:
    key_set = JsonWebKey.import_key_set(jwks)
    claims = jwt.decode(token, key_set)
    claims.validate()
    if claims.get("iss") != issuer:
        raise ValueError(f"id_token issuer mismatch: {claims.get('iss')} != {issuer}")
    audience = claims.get("aud")
    audiences = audience if isinstance(audience, list) else [audience]
    if client_id not in audiences:
        raise ValueError("id_token audience does not include the dashboard client")
    if claims.get("nonce") != nonce:
        raise ValueError("id_token nonce mismatch")
    return dict(claims)


def fetch_userinfo(issuer: str, access_token: str) -> dict:
    response = httpx.get(
        f"{issuer.rstrip('/')}/protocol/openid-connect/userinfo",
        headers={"Authorization": f"Bearer {access_token}"},
        timeout=15,
    )
    response.raise_for_status()
    return response.json()


def fetch_saml_metadata(issuer: str) -> str:
    response = httpx.get(f"{issuer.rstrip('/')}/protocol/saml/descriptor", timeout=15)
    response.raise_for_status()
    return response.text

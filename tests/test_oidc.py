from __future__ import annotations

import base64
import hashlib

from fastapi.testclient import TestClient

from control_plane.app import create_app
from control_plane.attestation import NonceStore
from control_plane.oidc import authorization_url, pkce_pair
from tests.conftest import make_settings, make_test_ca


def test_pkce_challenge_is_s256_of_verifier():
    verifier, challenge = pkce_pair()
    expected = (
        base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
    )
    assert challenge == expected


def test_authorization_url_contains_pkce_and_state():
    url = authorization_url(
        "http://localhost:8081/realms/trustfleet",
        "trustfleet-dashboard",
        "http://localhost:8000/dashboard/callback",
        "state-1",
        "challenge-1",
        "nonce-1",
    )
    assert "response_type=code" in url
    assert "code_challenge_method=S256" in url
    assert "state=state-1" in url
    assert "nonce=nonce-1" in url


def test_dashboard_redirects_to_keycloak(tmp_path):
    ca = make_test_ca(tmp_path)
    app = create_app(settings=make_settings(tmp_path), ca=ca, nonce_store=NonceStore())
    with TestClient(app) as client:
        response = client.get("/dashboard", follow_redirects=False)
    assert response.status_code == 302
    assert response.headers["location"].startswith(
        "http://localhost:8081/realms/trustfleet/protocol/openid-connect/auth"
    )
    assert "code_challenge_method=S256" in response.headers["location"]


def test_dashboard_revoke_requires_session(tmp_path):
    ca = make_test_ca(tmp_path)
    app = create_app(settings=make_settings(tmp_path), ca=ca, nonce_store=NonceStore())
    with TestClient(app) as client:
        response = client.post("/dashboard/revoke", data={"serial": "AB", "csrf": "nope"})
    assert response.status_code == 401

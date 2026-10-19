#!/usr/bin/env python3
"""Drive the real Keycloak OIDC authorization-code + PKCE flow.

Keycloak marks its session cookies Secure; browsers treat localhost as a secure
context but httpx does not send Secure cookies over http. The test therefore
forwards the cookies explicitly, exactly as a localhost browser would.

Writes a trace (no tokens or codes) to docs/sso_flow.txt.
"""

from __future__ import annotations

import html as html_lib
import re
import sys
from pathlib import Path

import httpx

BASE = "http://localhost:8000"
DASHBOARD = f"{BASE}/dashboard"


def _cookie_header(client: httpx.Client) -> str:
    return "; ".join(f"{cookie.name}={cookie.value}" for cookie in client.cookies.jar)


def sso_login(base: str = BASE) -> tuple[httpx.Client, list[str]]:
    client = httpx.Client(follow_redirects=False, timeout=30)
    trace: list[str] = []

    response = client.get(f"{base}/dashboard")
    trace.append(
        f"GET /dashboard -> {response.status_code} {response.headers.get('location', '')[:120]}"
    )
    if response.status_code != 302:
        raise RuntimeError(f"dashboard did not redirect to the IdP: {response.status_code}")

    login = client.get(response.headers["location"])
    trace.append(f"GET authorize -> {login.status_code} {login.url}")
    match = re.search(r'<form[^>]*id="kc-form-login"[^>]*action="([^"]+)"', login.text)
    if not match:
        raise RuntimeError("Keycloak login form not found")
    action = html_lib.unescape(match.group(1))
    cookies = _cookie_header(client)

    submitted = client.post(
        action,
        data={"username": "operator", "password": "operator", "credentialId": ""},
        headers={"Referer": str(login.url), "Cookie": cookies},
    )
    trace.append(f"POST credentials -> {submitted.status_code}")
    if submitted.status_code not in (302, 303):
        message = re.search(r'<p class="instruction">([^<]+)</p>', submitted.text)
        raise RuntimeError(
            f"login failed: {message.group(1) if message else submitted.status_code}"
        )

    callback = client.get(submitted.headers["location"])
    trace.append(
        f"GET /dashboard/callback -> {callback.status_code} {callback.headers.get('location', '')}"
    )
    if callback.status_code not in (302, 303):
        raise RuntimeError(f"callback failed: {callback.status_code} {callback.text[:200]}")

    dashboard = client.get(f"{base}/dashboard")
    trace.append(f"GET /dashboard (session) -> {dashboard.status_code}")
    if dashboard.status_code != 200 or "TrustFleet fleet" not in dashboard.text:
        raise RuntimeError("authenticated dashboard did not render")
    return client, trace


def dashboard_revoke(client: httpx.Client, serial: str, base: str = BASE) -> httpx.Response:
    page = client.get(f"{base}/dashboard")
    match = re.search(r'name="csrf" value="([^"]+)"', page.text)
    if not match:
        raise RuntimeError("CSRF token not found in dashboard")
    return client.post(
        f"{base}/dashboard/revoke",
        data={"csrf": match.group(1), "serial": serial},
    )


def main() -> int:
    try:
        client, trace = sso_login()
        metadata = client.get(f"{BASE}/saml/metadata")
        trace.append(f"GET /saml/metadata -> {metadata.status_code}")
        if metadata.status_code != 200:
            raise RuntimeError(f"SAML metadata failed: {metadata.text[:200]}")
        trace.append(f"SAML entity_id={metadata.json().get('entity_id')}")
        trace.append(f"SAML SSO endpoints={len(metadata.json().get('sso_services', []))}")
        trace.append("OIDC dashboard session: AUTHENTICATED")
    except Exception as exc:  # noqa: BLE001
        trace = [f"SSO FLOW FAILED: {exc}"]
        traced = "\n".join(trace) + "\n"
        Path("docs/sso_flow.txt").write_text(traced)
        print(traced)
        return 1
    traced = "TrustFleet SSO flow (Keycloak OIDC auth-code + PKCE)\n" + "\n".join(trace) + "\n"
    Path("docs/sso_flow.txt").write_text(traced)
    print(traced)
    return 0


if __name__ == "__main__":
    sys.exit(main())

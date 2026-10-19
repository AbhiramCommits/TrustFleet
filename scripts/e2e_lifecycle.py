#!/usr/bin/env python3
"""Full TrustFleet lifecycle: enroll, mTLS, 802.1X, revoke, rotate.

Every stage runs against the live stack (real swtpm quote, real CA, real
FreeRADIUS EAP-TLS, real Keycloak SSO session). Revocation is triggered through
the operator dashboard button, not a test-only API.
"""

from __future__ import annotations

import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from sso_flow import dashboard_revoke, sso_login  # noqa: E402

NODE = "trustfleet-node-ubuntu"
RADIUS_SECRET = "testing123"
DOCS = Path("docs/eap_tls_results.txt")
EAP_CONFIG = "/tmp/trustfleet-eap.conf"


def sh(cmd: list[str], timeout: int = 300) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, check=False)


def enroll() -> subprocess.CompletedProcess:
    return sh(
        [
            "docker",
            "exec",
            NODE,
            "python3",
            "/usr/local/bin/trustfleet-enroll.py",
            "--config",
            "/etc/trustfleet/node.json",
            "--force",
        ]
    )


def serial() -> str:
    proc = sh(
        [
            "docker",
            "exec",
            NODE,
            "openssl",
            "x509",
            "-in",
            "/var/lib/trustfleet/pki/node.crt",
            "-noout",
            "-serial",
        ]
    )
    return proc.stdout.strip().split("=")[-1]


def write_eap_config(
    cert: str = "/var/lib/trustfleet/pki/node-fullchain.pem",
    key: str = "/var/lib/trustfleet/pki/node.key",
) -> None:
    config = f"""network={{
    ssid="trustfleet"
    key_mgmt=WPA-EAP
    eap=TLS
    identity="{NODE}"
    ca_cert="/etc/trustfleet/ca.crt"
    client_cert="{cert}"
    private_key="{key}"
    private_key_passwd=""
}}
"""
    subprocess.run(
        ["docker", "exec", "-i", NODE, "sh", "-c", f"cat > {EAP_CONFIG}"],
        input=config,
        text=True,
        check=True,
    )


def radius_ip() -> str:
    proc = sh(["docker", "exec", NODE, "getent", "hosts", "radius"])
    return proc.stdout.split()[0]


def eap_test() -> tuple[bool, str]:
    proc = sh(
        [
            "docker",
            "exec",
            NODE,
            "eapol_test",
            "-c",
            EAP_CONFIG,
            "-a",
            radius_ip(),
            "-s",
            RADIUS_SECRET,
            "-p",
            "1812",
        ],
        timeout=120,
    )
    success = proc.returncode == 0 and any(
        line.strip() == "SUCCESS" for line in proc.stdout.splitlines()
    )
    return success, proc.stdout + proc.stderr


def agent_once() -> tuple[int, str]:
    proc = sh(
        [
            "docker",
            "exec",
            NODE,
            "/usr/local/bin/trustfleet-agent",
            "--config",
            "/etc/trustfleet/agent.json",
            "--once",
        ],
        timeout=120,
    )
    return proc.returncode, proc.stdout + proc.stderr


def tail(text: str, lines: int = 12) -> str:
    return "\n".join(text.splitlines()[-lines:])


def make_foreign_cert(directory: Path) -> tuple[Path, Path]:
    shutil.rmtree(directory, ignore_errors=True)
    directory.mkdir(parents=True)
    subprocess.run(
        [
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-keyout",
            str(directory / "ca.key"),
            "-out",
            str(directory / "ca.crt"),
            "-days",
            "2",
            "-subj",
            "/CN=Foreign CA",
        ],
        check=True,
        capture_output=True,
    )
    subprocess.run(
        [
            "openssl",
            "req",
            "-new",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-keyout",
            str(directory / "client.key"),
            "-out",
            str(directory / "client.csr"),
            "-subj",
            "/CN=foreign-node",
        ],
        check=True,
        capture_output=True,
    )
    subprocess.run(
        [
            "openssl",
            "x509",
            "-req",
            "-in",
            str(directory / "client.csr"),
            "-CA",
            str(directory / "ca.crt"),
            "-CAkey",
            str(directory / "ca.key"),
            "-CAcreateserial",
            "-out",
            str(directory / "client.crt"),
            "-days",
            "2",
        ],
        check=True,
        capture_output=True,
    )
    return directory / "client.crt", directory / "client.key"


def main() -> int:
    stages: list[str] = []
    eap_log: list[str] = [
        f"TrustFleet EAP-TLS results ({time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())})"
    ]
    failures = 0

    def stage(name: str, ok: bool, detail: str = "") -> None:
        nonlocal failures
        line = f"{'PASS' if ok else 'FAIL'} {name}{(': ' + detail) if detail else ''}"
        print(line, flush=True)
        stages.append(line)
        if not ok:
            failures += 1

    proc = enroll()
    current_serial = serial() if proc.returncode == 0 else ""
    stage("enroll (TPM quote + CA policy)", proc.returncode == 0, f"serial={current_serial}")

    code, output = agent_once()
    stage("agent mTLS heartbeat", code == 0 and "HEARTBEAT_OK" in output, f"exit={code}")

    write_eap_config()
    ok, output = eap_test()
    eap_log.append("\n=== valid attested cert ===\n" + tail(output, 18))
    stage("EAP-TLS valid cert SUCCESS", ok)

    with tempfile.TemporaryDirectory() as tmp:
        foreign_cert, foreign_key = make_foreign_cert(Path(tmp))
        subprocess.run(["docker", "cp", str(foreign_cert), f"{NODE}:/tmp/foreign.crt"], check=True)
        subprocess.run(["docker", "cp", str(foreign_key), f"{NODE}:/tmp/foreign.key"], check=True)
        write_eap_config("/tmp/foreign.crt", "/tmp/foreign.key")
        ok, output = eap_test()
        eap_log.append("\n=== foreign CA cert (expected FAILURE) ===\n" + tail(output, 18))
        stage("EAP-TLS foreign CA FAILURE", not ok)
    write_eap_config()

    try:
        client, trace = sso_login()
        revoke = dashboard_revoke(client, current_serial)
        ok = revoke.status_code in (200, 302, 303)
        stage("operator dashboard revoke (OIDC session)", ok, f"http={revoke.status_code}")
    except Exception as exc:  # noqa: BLE001
        stage("operator dashboard revoke (OIDC session)", False, str(exc))
        trace = []

    t0 = time.monotonic()
    agent_code = 1
    agent_output = ""
    while time.monotonic() - t0 < 20:
        agent_code, agent_output = agent_once()
        if agent_code == 3 and "REJECTED_REVOKED" in agent_output:
            break
        time.sleep(0.5)
    agent_propagation = time.monotonic() - t0
    stage(
        "agent mTLS rejected after revocation",
        agent_code == 3 and "REJECTED_REVOKED" in agent_output,
        f"{agent_propagation:.2f}s",
    )

    t0 = time.monotonic()
    eap_ok = True
    eap_output = ""
    while time.monotonic() - t0 < 25:
        eap_ok, eap_output = eap_test()
        if not eap_ok:
            break
        time.sleep(0.5)
    eap_propagation = time.monotonic() - t0
    eap_log.append("\n=== revoked cert (expected FAILURE) ===\n" + tail(eap_output, 18))
    stage("EAP-TLS revoked cert FAILURE", not eap_ok, f"{eap_propagation:.2f}s")

    proc = enroll()
    new_serial = serial() if proc.returncode == 0 else ""
    stage("node re-enrolls (new TPM quote)", proc.returncode == 0, f"serial={new_serial}")

    code, output = agent_once()
    stage("agent mTLS green after rotation", code == 0 and "HEARTBEAT_OK" in output, f"exit={code}")

    write_eap_config()
    ok, output = eap_test()
    eap_log.append("\n=== new cert after rotation ===\n" + tail(output, 18))
    stage("EAP-TLS green after rotation", ok)

    eap_log.append("\n=== propagation ===\n")
    eap_log.append(f"agent rejection: {agent_propagation:.2f}s")
    eap_log.append(f"EAP-TLS rejection (CRL refresh window): {eap_propagation:.2f}s")
    eap_log.append("\n=== SSO trace ===\n" + "\n".join(trace))
    DOCS.write_text("\n".join(eap_log) + "\n")

    print("\nLifecycle summary:")
    for line in stages:
        print(line)
    print(f"E2E_LIFECYCLE {'PASS' if failures == 0 else 'FAIL'}")
    return 0 if failures == 0 else 1


if __name__ == "__main__":
    sys.exit(main())

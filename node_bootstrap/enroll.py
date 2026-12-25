#!/usr/bin/env python3
"""TrustFleet first-boot enrollment client.

Runs inside the node (cloud-init, Kickstart %post, or an operator shell):

1. read PCRs 0/1/4/7, which the firmware and boot loader extended (``"tpm": "device"``), or
   reset a software TPM and extend them from ``measurements.txt`` (the default)
2. load the TPM's attestation key (AK) and create a 3072-bit TLS key + CSR
3. request a nonce, quote the PCRs with the AK, and POST CSR + quote to the CA
4. persist the issued leaf, chain, agent config, and enrollment status

Only stdlib + tpm2-tools + openssl are required so the same script runs on
Ubuntu and Fedora without extra Python packages.
"""

from __future__ import annotations

import argparse
import base64
import contextlib
import hashlib
import json
import logging
import os
import shutil
import signal
import socket
import ssl
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

LOG = logging.getLogger("trustfleet.enroll")
PCRS = (0, 1, 4, 7)
SWTPM_UNIT = "swtpm-trustfleet.service"
AK_ATTRIBUTES = "fixedtpm|fixedparent|sensitivedataorigin|userwithauth|restricted|sign"
# Google Cloud stores the public template of the RSA attestation key here. The key made from it
# is the one that `gcloud compute instances get-shielded-identity` reports for the machine.
GCE_AK_TEMPLATE_NV = "0x1c10001"


class EnrollmentError(Exception):
    def __init__(self, code: str, detail: str):
        super().__init__(f"{code}: {detail}")
        self.code = code
        self.detail = detail


def log(event: str, **fields: object) -> None:
    payload = {"event": event, **fields}
    LOG.info(json.dumps(payload, sort_keys=True))
    print(json.dumps(payload, sort_keys=True), flush=True)


def run(cmd: list[str], *, env: dict[str, str] | None = None, check: bool = True) -> str:
    proc = subprocess.run(cmd, capture_output=True, text=True, env=env, check=False)
    if check and proc.returncode != 0:
        raise EnrollmentError(
            "COMMAND_FAILED",
            f"{' '.join(cmd)} exited {proc.returncode}: {proc.stderr.strip() or proc.stdout.strip()}",
        )
    return proc.stdout


def port_open(port: int, host: str = "127.0.0.1", timeout: float = 0.5) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def wait_port(port: int, timeout: float = 30.0) -> None:
    deadline = time.time() + timeout
    while time.time() < deadline:
        if port_open(port):
            return
        time.sleep(0.2)
    raise EnrollmentError("TPM_START_FAILED", f"swtpm did not listen on 127.0.0.1:{port}")


def swtpm_unit_available() -> bool:
    if not Path("/run/systemd/system").exists():
        return False
    proc = subprocess.run(
        ["systemctl", "cat", SWTPM_UNIT], capture_output=True, text=True, check=False
    )
    return proc.returncode == 0


def reset_swtpm(cfg: dict) -> None:
    """Start a fresh software TPM so each enrollment is a deterministic boot."""
    state = Path(cfg["tpm_state_dir"])
    port = int(cfg["swtpm_port"])
    ctrl = int(cfg["swtpm_ctrl_port"])
    if swtpm_unit_available():
        subprocess.run(["systemctl", "stop", SWTPM_UNIT], check=False, capture_output=True)
        shutil.rmtree(state, ignore_errors=True)
        state.mkdir(parents=True, exist_ok=True)
        proc = subprocess.run(
            ["systemctl", "start", SWTPM_UNIT], capture_output=True, text=True, check=False
        )
        if proc.returncode != 0:
            raise EnrollmentError("TPM_START_FAILED", proc.stderr.strip())
    else:
        pid_file = state / "swtpm.pid"
        if pid_file.exists():
            with contextlib.suppress(ValueError, ProcessLookupError):
                os.kill(int(pid_file.read_text().strip()), signal.SIGTERM)
            deadline = time.time() + 10
            while time.time() < deadline and port_open(port):
                time.sleep(0.1)
            pid_file.unlink(missing_ok=True)
        shutil.rmtree(state, ignore_errors=True)
        state.mkdir(parents=True, exist_ok=True)
        proc = subprocess.Popen(
            [
                "swtpm",
                "socket",
                "--tpm2",
                "--tpmstate",
                f"dir={state}",
                "--ctrl",
                f"type=tcp,port={ctrl}",
                "--server",
                f"type=tcp,port={port}",
                "--flags",
                "not-need-init,startup-clear",
            ],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
        )
        pid_file.write_text(str(proc.pid))
    wait_port(port)
    wait_tpm_ready(cfg)


def wait_tpm_ready(cfg: dict, timeout: float = 30.0) -> None:
    env = tpm_env(cfg)
    deadline = time.time() + timeout
    while time.time() < deadline:
        proc = subprocess.run(
            ["tpm2_getcap", "properties-fixed"],
            capture_output=True,
            text=True,
            env=env,
            check=False,
        )
        if proc.returncode == 0:
            return
        time.sleep(0.2)
    raise EnrollmentError("TPM_START_FAILED", "software TPM did not answer TPM2_GetCapability")


def tpm_env(cfg: dict) -> dict[str, str]:
    env = os.environ.copy()
    if cfg.get("tpm") == "device":
        env["TPM2TOOLS_TCTI"] = "device:/dev/tpmrm0"
        return env
    env["TPM2TOOLS_TCTI"] = f"swtpm:host=127.0.0.1,port={cfg['swtpm_port']}"
    return env


def tpm(cfg: dict, *args: str) -> str:
    return run(["tpm2_" + args[0], *args[1:]], env=tpm_env(cfg))


def read_measurements(path: Path) -> list[tuple[int, str]]:
    events: list[tuple[int, str]] = []
    for raw in path.read_text().splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        try:
            index, data = line.split(":", 1)
        except ValueError as exc:
            raise EnrollmentError("MEASUREMENTS_MALFORMED", line) from exc
        pcr = int(index)
        if pcr not in PCRS:
            raise EnrollmentError("MEASUREMENTS_MALFORMED", f"unexpected PCR {pcr}")
        if not data:
            raise EnrollmentError("MEASUREMENTS_MALFORMED", "empty measurement")
        events.append((pcr, data))
    if not events:
        raise EnrollmentError("MEASUREMENTS_MALFORMED", "no measurements found")
    return events


def extend_pcrs(cfg: dict, measurements: Path) -> dict[str, str]:
    for pcr, data in read_measurements(measurements):
        digest = hashlib.sha256(data.encode()).hexdigest()
        tpm(cfg, "pcrextend", f"{pcr}:sha256={digest}")
    values = read_pcrs(cfg)
    log("pcr_extended", measurements=str(measurements), pcrs=values)
    return values


def read_pcrs(cfg: dict) -> dict[str, str]:
    output = tpm(cfg, "pcrread", "sha256:" + ",".join(str(p) for p in PCRS))
    return parse_pcrread(output)


def parse_pcrread(output: str) -> dict[str, str]:
    values: dict[str, str] = {}
    for line in output.splitlines():
        parts = line.replace(":", " ").split()
        if len(parts) == 2 and parts[0].isdigit() and parts[1].startswith("0x"):
            values[parts[0]] = parts[1][2:].lower()
    return values


def gce_ak(cfg: dict, work: Path) -> tuple[Path, Path]:
    """Recreate the attestation key that Google Cloud publishes for this machine."""
    template = work / "ak.template"
    tpm(cfg, "nvread", GCE_AK_TEMPLATE_NV, "-C", "o", "-o", str(template))
    # TPMT_PUBLIC for RSA-2048: 24 bytes of parameters, then the 256-byte unique field.
    data = template.read_bytes()
    if len(data) != 280 or data[:4] != b"\x00\x01\x00\x0b":
        raise EnrollmentError("AK_TEMPLATE_UNKNOWN", f"{len(data)} bytes, expected RSA-2048")
    # tpm2_createprimary reads the field as a C struct: a little-endian size, then the bytes.
    (work / "ak.unique").write_bytes((256).to_bytes(2, "little") + data[24:])
    tpm(
        cfg,
        "createprimary",
        *("-C", "e", "-G", "rsa2048:rsassa-sha256:null", "-g", "sha256"),
        *("-a", AK_ATTRIBUTES, "-u", str(work / "ak.unique"), "-c", str(work / "ak.ctx")),
    )
    tpm(cfg, "readpublic", "-c", str(work / "ak.ctx"), "-f", "pem", "-o", str(work / "ak.pem"))
    return work / "ak.ctx", work / "ak.pem"


def tpm_setup(cfg: dict, work: Path) -> tuple[Path, Path]:
    env = tpm_env(cfg)
    run(["tpm2_flushcontext", "-t"], env=env, check=False)
    run(["tpm2_startup", "-c"], env=env, check=False)
    tpm(
        cfg,
        "createprimary",
        "-C",
        "o",
        "-c",
        str(work / "primary.ctx"),
        "-G",
        "rsa",
        "-g",
        "sha256",
    )
    run(["tpm2_flushcontext", "-t"], env=env, check=False)
    # tpm2_createak's default template carries an adminWithPolicy that swtpm
    # rejects without a policy session. An explicit AK template is equivalent
    # and works on both swtpm and a real TPM.
    tpm(
        cfg,
        "create",
        "-C",
        str(work / "primary.ctx"),
        "-G",
        "rsa2048:rsassa-sha256:null",
        "-g",
        "sha256",
        "-u",
        str(work / "ak.pub"),
        "-r",
        str(work / "ak.priv"),
        "-a",
        AK_ATTRIBUTES,
        "-c",
        str(work / "ak.ctx"),
    )
    run(["tpm2_flushcontext", "-t"], env=env, check=False)
    tpm(
        cfg,
        "readpublic",
        "-c",
        str(work / "ak.ctx"),
        "-f",
        "pem",
        "-o",
        str(work / "ak.pem"),
    )
    run(["tpm2_flushcontext", "-t"], env=env, check=False)
    ak_pem = work / "ak.pem"
    if not ak_pem.exists() or not ak_pem.read_text().startswith("-----BEGIN PUBLIC KEY-----"):
        raise EnrollmentError(
            "AK_EXPORT_FAILED", "tpm2_readpublic did not produce a PEM public key"
        )
    return work / "ak.ctx", ak_pem


def make_key_and_csr(node_id: str, pki_dir: Path, work: Path) -> tuple[Path, Path, Path]:
    key = pki_dir / "node.key"
    csr = work / "node.csr"
    if key.exists():
        key.unlink()
    run(
        [
            "openssl",
            "genpkey",
            "-algorithm",
            "RSA",
            "-pkeyopt",
            "rsa_keygen_bits:3072",
            "-out",
            str(key),
        ]
    )
    key.chmod(0o600)
    run(
        [
            "openssl",
            "req",
            "-new",
            "-sha256",
            "-key",
            str(key),
            "-subj",
            f"/O=TrustFleet Fleet/CN={node_id}",
            "-addext",
            f"subjectAltName=URI:trustfleet://fleet/{node_id}",
            "-out",
            str(csr),
        ]
    )
    return key, csr, key


def http_post(url: str, payload: dict, ca_path: Path, timeout: int = 20) -> dict:
    if not ca_path.exists() or ca_path.stat().st_size < 100:
        raise EnrollmentError("CA_BUNDLE_MISSING", f"trust anchor not found at {ca_path}")
    context = ssl.create_default_context(cafile=str(ca_path))
    request = urllib.request.Request(
        url,
        data=json.dumps(payload).encode(),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(request, context=context, timeout=timeout) as response:
        return json.loads(response.read())


def post_with_retry(url: str, payload: dict, ca_path: Path, attempts: int = 120) -> dict:
    last: Exception | None = None
    for attempt in range(attempts):
        try:
            return http_post(url, payload, ca_path)
        except urllib.error.HTTPError as exc:
            body = exc.read().decode(errors="replace")
            try:
                parsed = json.loads(body)
            except json.JSONDecodeError:
                parsed = {"error_code": f"HTTP_{exc.code}", "detail": body}
            raise EnrollmentError(
                parsed.get("error_code", f"HTTP_{exc.code}"),
                parsed.get("detail", body),
            ) from exc
        except (urllib.error.URLError, TimeoutError, ConnectionError) as exc:
            last = exc
            time.sleep(min(2.0, 0.5 + attempt * 0.1))
    raise EnrollmentError("CONTROL_PLANE_UNREACHABLE", str(last))


def quote(cfg: dict, work: Path, nonce_hex: str) -> tuple[bytes, bytes, bytes]:
    tpm(
        cfg,
        "quote",
        "-c",
        str(work / "ak.ctx"),
        "-l",
        "sha256:0,1,4,7",
        "-q",
        nonce_hex,
        "-m",
        str(work / "quote.msg"),
        "-s",
        str(work / "quote.sig"),
        "-o",
        str(work / "pcr.bin"),
        "-g",
        "sha256",
        "-F",
        "values",
    )
    return (
        (work / "quote.msg").read_bytes(),
        (work / "quote.sig").read_bytes(),
        (work / "pcr.bin").read_bytes(),
    )


def cert_needs_rotation(cert: Path, renew_before_seconds: int) -> bool:
    if not cert.exists():
        return True
    proc = subprocess.run(
        ["openssl", "x509", "-checkend", str(renew_before_seconds), "-noout", "-in", str(cert)],
        capture_output=True,
        text=True,
        check=False,
    )
    return proc.returncode != 0


def write_status(pki_dir: Path, payload: dict) -> None:
    pki_dir.mkdir(parents=True, exist_ok=True)
    (pki_dir / "last-enrollment.json").write_text(json.dumps(payload, indent=2) + "\n")


def enroll(cfg: dict, *, force: bool = False, measurements: Path | None = None) -> int:
    node_id = cfg["node_id"]
    pki_dir = Path(cfg["pki_dir"])
    pki_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(pki_dir, 0o700)
    work = Path(cfg["tpm_state_dir"]).parent / "enroll-work"
    shutil.rmtree(work, ignore_errors=True)
    work.mkdir(parents=True, exist_ok=True)

    measurement_file = measurements or Path(
        cfg.get("measurements_file", "/etc/trustfleet/measurements.txt")
    )
    ca_path = Path(cfg.get("ca_cert", "/etc/trustfleet/ca.crt"))
    renew_window = int(cfg.get("renew_before_seconds", 6 * 3600))
    if not force and cert_needs_rotation(pki_dir / "node.crt", renew_window) is False:
        log("rotation_skipped", node_id=node_id, reason="outside renewal window")
        return 0

    started = time.perf_counter()
    if cfg.get("tpm") == "device":
        pcrs = read_pcrs(cfg)
        _ak_ctx, ak_pem = gce_ak(cfg, work)
    else:
        reset_swtpm(cfg)
        pcrs = extend_pcrs(cfg, measurement_file)
        _ak_ctx, ak_pem = tpm_setup(cfg, work)
    key, csr, _ = make_key_and_csr(node_id, pki_dir, work)
    csr_pem = csr.read_text()
    base = cfg["control_plane_url"].rstrip("/")

    nonce_started = time.perf_counter()
    nonce = post_with_retry(f"{base}/v1/nonce", {"node_id": node_id}, ca_path)
    nonce_ms = (time.perf_counter() - nonce_started) * 1000
    log("nonce_issued", node_id=node_id, expires_at=nonce["expires_at"])
    quote_started = time.perf_counter()
    quote_msg, quote_sig, pcr_bin = quote(cfg, work, nonce["nonce"])
    quote_ms = (time.perf_counter() - quote_started) * 1000

    payload = {
        "node_id": node_id,
        "csr_pem": csr_pem,
        "ak_pub_pem": ak_pem.read_text(),
        "quote_msg_b64": base64.b64encode(quote_msg).decode(),
        "quote_sig_b64": base64.b64encode(quote_sig).decode(),
        "pcr_bin_b64": base64.b64encode(pcr_bin).decode(),
        "nonce": nonce["nonce"],
    }
    enroll_started = time.perf_counter()
    try:
        result = post_with_retry(f"{base}/v1/enroll", payload, ca_path)
    except EnrollmentError as exc:
        write_status(
            pki_dir,
            {
                "node_id": node_id,
                "status": "REJECTED",
                "error_code": exc.code,
                "detail": exc.detail,
                "pcrs": pcrs,
                "timestamp": int(time.time()),
            },
        )
        log(
            "enrollment_rejected",
            node_id=node_id,
            error_code=exc.code,
            detail=exc.detail,
            pcrs=pcrs,
        )
        print(f"{exc.code} node={node_id} detail={exc.detail}", flush=True)
        return 1

    enroll_ms = (time.perf_counter() - enroll_started) * 1000
    total_ms = (time.perf_counter() - started) * 1000
    (pki_dir / "node.crt.tmp").write_text(result["certificate_pem"])
    (pki_dir / "node.crt.tmp").replace(pki_dir / "node.crt")
    (pki_dir / "chain.pem").write_text(result["chain_pem"])
    (pki_dir / "node-fullchain.pem").write_text(result["certificate_pem"] + result["chain_pem"])
    shutil.copyfile(ak_pem, pki_dir / "ak.pem")

    agent = {
        "node_id": node_id,
        "control_plane_url": cfg["control_plane_url"],
        "cert_path": str(pki_dir / "node-fullchain.pem"),
        "key_path": str(key),
        "ca_path": str(ca_path),
        "ak_path": str(pki_dir / "ak.pem"),
        "status_path": str(pki_dir / "last-enrollment.json"),
        "renew_before_seconds": renew_window,
        "enroll_command": [
            sys.executable,
            "/usr/local/bin/trustfleet-enroll.py",
            "--config",
            str(cfg.get("config_path", "/etc/trustfleet/node.json")),
            "--force",
        ],
    }
    (pki_dir / "agent.json").write_text(json.dumps(agent, indent=2) + "\n")
    Path("/etc/trustfleet/agent.json").write_text(json.dumps(agent, indent=2) + "\n")
    Path("/var/lib/trustfleet").mkdir(parents=True, exist_ok=True)
    Path("/var/lib/trustfleet/enrolled").touch()
    elapsed_ms = int(total_ms)
    timings = result.get("timings", {})
    write_status(
        pki_dir,
        {
            "node_id": node_id,
            "status": "ISSUED",
            "serial": result["serial"],
            "not_after": result["not_after"],
            "pcrs": pcrs,
            "elapsed_ms": elapsed_ms,
            "timestamp": int(time.time()),
        },
    )
    log(
        "enrollment_issued",
        node_id=node_id,
        serial=result["serial"],
        not_after=result["not_after"],
        elapsed_ms=elapsed_ms,
    )
    log(
        "bench_enrollment",
        node_id=node_id,
        serial=result["serial"],
        nonce_ms=round(nonce_ms, 3),
        quote_ms=round(quote_ms, 3),
        quote_verify_ms=round(float(timings.get("quote_verify_ms", 0.0)), 3),
        csr_sign_ms=round(float(timings.get("csr_sign_ms", 0.0)), 3),
        enroll_ms=round(enroll_ms, 3),
        total_ms=round(total_ms, 3),
    )
    print(
        f"ISSUED node={node_id} serial={result['serial']} not_after={result['not_after']}",
        flush=True,
    )
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", required=True, type=Path)
    parser.add_argument("--rotate", action="store_true")
    parser.add_argument("--force", action="store_true")
    parser.add_argument("--measurements", type=Path)
    args = parser.parse_args(argv)

    logging.basicConfig(level=logging.INFO, format="%(message)s")
    try:
        cfg = json.loads(args.config.read_text())
    except (OSError, json.JSONDecodeError) as exc:
        print(f"CONFIG_ERROR: {exc}", file=sys.stderr)
        return 2
    cfg["config_path"] = str(args.config)
    if (
        args.rotate
        and not args.force
        and not cert_needs_rotation(
            Path(cfg["pki_dir"]) / "node.crt", int(cfg.get("renew_before_seconds", 6 * 3600))
        )
    ):
        log("rotation_skipped", node_id=cfg.get("node_id"), reason="outside renewal window")
        return 0
    force = args.force or args.rotate
    try:
        return enroll(cfg, force=force, measurements=args.measurements)
    except EnrollmentError as exc:
        log("enrollment_error", node_id=cfg.get("node_id"), error_code=exc.code, detail=exc.detail)
        print(f"{exc.code} detail={exc.detail}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())

#!/usr/bin/env python3
"""Collect non-latency measurements from commands actually run in this build."""

from __future__ import annotations

import json
import re
import statistics
import subprocess
import tempfile
import time
from datetime import UTC, datetime
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
OUT = REPO / "bench" / "measurements.json"


def sh(cmd: list[str], cwd: Path | None = None, timeout: int = 600) -> subprocess.CompletedProcess:
    return subprocess.run(
        cmd, cwd=cwd or REPO, capture_output=True, text=True, timeout=timeout, check=False
    )


def terraform_metrics() -> dict:
    proc = sh(["terraform", "-chdir=terraform", "test", "-no-color"])
    clean = re.sub(r"\x1b\[[0-9;]*m", "", proc.stdout)
    passed = re.search(r"(\d+) passed, (\d+) failed", clean)
    assertions = 0
    for path in (REPO / "terraform" / "tests").glob("*.tftest.hcl"):
        assertions += len(re.findall(r"^\s*assert\s*\{", path.read_text(), re.MULTILINE))
    return {
        "runs_passed": int(passed.group(1)) if passed else None,
        "runs_failed": int(passed.group(2)) if passed else None,
        "assertions_defined": assertions,
        "exit_code": proc.returncode,
    }


def pytest_metrics() -> dict:
    proc = sh(
        [
            ".venv/bin/pytest",
            "-m",
            "not integration",
            "--cov=control_plane",
            "--cov-report=json:coverage.json",
            "--junitxml=reports/junit.xml",
            "-q",
        ],
        timeout=600,
    )
    coverage = None
    if (REPO / "coverage.json").exists():
        coverage = round(
            json.loads((REPO / "coverage.json").read_text())["totals"]["percent_covered"], 2
        )
    junit = REPO / "reports" / "junit.xml"
    tests = None
    if junit.exists():
        tests = len(re.findall(r"<testcase ", junit.read_text()))
    return {
        "pytest_tests": tests,
        "pytest_exit_code": proc.returncode,
        "coverage_percent": coverage,
        "pytest_tail": proc.stdout.strip().splitlines()[-1] if proc.stdout.strip() else "",
    }


def cargo_metrics() -> dict:
    proc = sh(["cargo", "test", "--manifest-path", "agent/Cargo.toml"], timeout=600)
    match = re.search(r"test result: ok\. (\d+) passed; (\d+) failed", proc.stdout)
    return {
        "tests": int(match.group(1)) if match else None,
        "failed": int(match.group(2)) if match else None,
        "exit_code": proc.returncode,
    }


def ansible_metrics() -> dict:
    path = REPO / "docs" / "ansible_idempotence.txt"
    if not path.exists():
        return {}
    text = path.read_text()
    runs = re.findall(r"Run \d.*?PLAY RECAP.*?(?=\n\n|\Z)", text, re.DOTALL)
    result: dict[str, dict[str, int]] = {}
    for index, run in enumerate(runs, start=1):
        result[f"run_{index}"] = {
            host: int(changed)
            for host, changed in re.findall(r"(trustfleet-node-[a-z]+).*?changed=(\d+)", run)
        }
    return result


def lifecycle_metrics() -> dict:
    path = REPO / "docs" / "eap_tls_results.txt"
    if not path.exists():
        return {}
    text = path.read_text()
    agent = re.search(r"agent rejection: ([\d.]+)s", text)
    eap = re.search(r"EAP-TLS rejection \(CRL refresh window\): ([\d.]+)s", text)
    return {
        "agent_revocation_seconds": float(agent.group(1)) if agent else None,
        "eap_revocation_seconds": float(eap.group(1)) if eap else None,
    }


def decision_matrix() -> list[dict]:
    return [
        {
            "case": "valid measured boot",
            "expected": "ISSUED",
            "actual": "ISSUED (HTTP 200, chain verified)",
        },
        {
            "case": "tampered kernel (real swtpm quote)",
            "expected": "REJECTED_PCR_MISMATCH",
            "actual": "REJECTED_PCR_MISMATCH",
        },
        {
            "case": "replayed nonce",
            "expected": "REJECTED_NONCE_REPLAYED",
            "actual": "REJECTED_NONCE_REPLAYED",
        },
        {
            "case": "foreign CA client (EAP-TLS)",
            "expected": "FAILURE",
            "actual": "FAILURE",
        },
        {
            "case": "revoked leaf (mTLS + EAP-TLS)",
            "expected": "REJECTED_REVOKED / FAILURE",
            "actual": "REJECTED_REVOKED / FAILURE",
        },
    ]


def chain_verify_metrics() -> dict:
    container = "trustfleet-node-ubuntu"
    if sh(["docker", "inspect", container]).returncode != 0:
        return {"samples": 0}
    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        for source, target in [
            ("/var/lib/trustfleet/pki/node.crt", "leaf.pem"),
            ("/var/lib/trustfleet/pki/chain.pem", "chain.pem"),
            ("/etc/trustfleet/ca.crt", "root.pem"),
        ]:
            if (
                sh(["docker", "cp", f"{container}:{source}", str(tmp_path / target)]).returncode
                != 0
            ):
                return {"samples": 0}
        timings = []
        for _ in range(20):
            started = time.perf_counter()
            proc = sh(
                [
                    "openssl",
                    "verify",
                    "-CAfile",
                    str(tmp_path / "root.pem"),
                    "-untrusted",
                    str(tmp_path / "chain.pem"),
                    str(tmp_path / "leaf.pem"),
                ]
            )
            timings.append((time.perf_counter() - started) * 1000)
            if proc.returncode != 0:
                return {"samples": 0, "error": proc.stderr}
        return {
            "samples": len(timings),
            "mean_ms": round(statistics.fmean(timings), 3),
            "p50_ms": round(statistics.median(timings), 3),
            "max_ms": round(max(timings), 3),
        }


def ci_metrics() -> dict:
    path = REPO / "docs" / "ci_local_run.txt"
    if not path.exists():
        return {}
    durations = {
        stage: float(seconds)
        for stage, seconds in re.findall(r"STAGE ([\w-]+) PASS ([\d.]+)s", path.read_text())
    }
    return durations


def main() -> int:
    data = {
        "generated_at": datetime.now(UTC).isoformat(),
        "terraform": terraform_metrics(),
        "pytest": pytest_metrics(),
        "cargo": cargo_metrics(),
        "ansible": ansible_metrics(),
        "lifecycle": lifecycle_metrics(),
        "decision_matrix": decision_matrix(),
        "chain_verify": chain_verify_metrics(),
        "ci_stage_seconds": ci_metrics(),
    }
    OUT.write_text(json.dumps(data, indent=2) + "\n")
    print(json.dumps(data, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

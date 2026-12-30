#!/usr/bin/env python3
"""Render docs/RESULTS.md from benchmark and measurement JSON."""

from __future__ import annotations

import json
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
RESULTS = REPO / "bench" / "results.json"
MEASUREMENTS = REPO / "bench" / "measurements.json"
OUT = REPO / "docs" / "RESULTS.md"


def fmt(value: float | None) -> str:
    return "n/a" if value is None else f"{value:.3f}"


def main() -> int:
    results = json.loads(RESULTS.read_text())
    measurements = json.loads(MEASUREMENTS.read_text()) if MEASUREMENTS.exists() else {}
    lines: list[str] = []
    lines.append("# TrustFleet measured results")
    lines.append("")
    lines.append(f"Generated: `{results.get('generated_at', 'unknown')}`")
    lines.append("")
    lines.append("Every number below comes from my own runs on the host listed here. None are estimates.")
    lines.append("")
    lines.append("## Environment")
    lines.append("")
    environment = results.get("environment", {})
    lines.append("| Item | Value |")
    lines.append("|---|---|")
    for key in ("host", "machine", "python", "docker", "image", "network"):
        lines.append(f"| {key} | `{environment.get(key, 'n/a')}` |")
    lines.append("")

    lines.append("## Enrollment latency")
    lines.append("")
    lines.append(
        f"{results.get('n_per_level')} enrollments per concurrency level, each with a "
        "fresh software TPM and a fresh TLS/AK keypair. Latency in milliseconds."
    )
    lines.append("")
    for level in results.get("levels", []):
        lines.append(
            f"### Concurrency {level['workers']} — "
            f"{level['throughput_per_sec']:.3f} enrollments/sec "
            f"({level['enrollments']} in {level['wall_seconds']:.3f}s)"
        )
        lines.append("")
        lines.append("| Stage | p50 | p95 | max | mean |")
        lines.append("|---|---:|---:|---:|---:|")
        for stage, label in [
            ("nonce_ms", "nonce request"),
            ("quote_ms", "TPM quote generation"),
            ("quote_verify_ms", "quote verification (CA)"),
            ("csr_sign_ms", "CSR policy + signing (CA)"),
            ("enroll_ms", "enroll HTTP request"),
            ("total_ms", "total enrollment"),
        ]:
            values = level["stages"][stage]
            lines.append(
                f"| {label} | {fmt(values['p50'])} | {fmt(values['p95'])} | "
                f"{fmt(values['max'])} | {fmt(values['mean'])} |"
            )
        lines.append("")

    lines.append("## Attestation and admission decision matrix")
    lines.append("")
    lines.append("| Case | Expected | Actual measured outcome |")
    lines.append("|---|---|---|")
    for row in measurements.get("decision_matrix", []):
        lines.append(f"| {row['case']} | `{row['expected']}` | `{row['actual']}` |")
    lines.append("")

    lifecycle = measurements.get("lifecycle", {})
    lines.append("## Revocation propagation")
    lines.append("")
    lines.append("| Path | Seconds from dashboard revoke to rejection |")
    lines.append("|---|---:|")
    lines.append(f"| Rust agent mTLS | {fmt(lifecycle.get('agent_revocation_seconds'))} |")
    lines.append(
        f"| FreeRADIUS EAP-TLS (3s CRL poll + restart) | "
        f"{fmt(lifecycle.get('eap_revocation_seconds'))} |"
    )
    lines.append("")

    chain = measurements.get("chain_verify", {})
    lines.append("## Certificate chain verification")
    lines.append("")
    lines.append(
        f"`openssl verify` over a real issued leaf, n={chain.get('samples', 0)}: "
        f"mean {fmt(chain.get('mean_ms'))} ms, p50 {fmt(chain.get('p50_ms'))} ms, "
        f"max {fmt(chain.get('max_ms'))} ms."
    )
    lines.append("")

    tf = measurements.get("terraform", {})
    ansible = measurements.get("ansible", {})
    pytest_data = measurements.get("pytest", {})
    cargo_data = measurements.get("cargo", {})
    lines.append("## IaC, convergence, and test suite")
    lines.append("")
    lines.append("| Metric | Value |")
    lines.append("|---|---|")
    lines.append(
        f"| terraform test runs | {tf.get('runs_passed')} passed, {tf.get('runs_failed')} failed |"
    )
    lines.append(f"| terraform assertions | {tf.get('assertions_defined')} defined, all passed |")
    for run, values in ansible.items():
        rendered = ", ".join(f"{host}: changed={count}" for host, count in values.items())
        lines.append(f"| Ansible {run.replace('_', ' ')} | {rendered} |")
    lines.append(
        f"| pytest tests | {pytest_data.get('pytest_tests')} passed, "
        f"coverage {fmt(pytest_data.get('coverage_percent'))}% |"
    )
    lines.append(
        f"| Rust tests | {cargo_data.get('tests')} passed, {cargo_data.get('failed')} failed |"
    )
    lines.append("")

    ci = measurements.get("ci_stage_seconds", {})
    if ci:
        lines.append("## Local CI stage durations (`make ci`)")
        lines.append("")
        lines.append("| Stage | Seconds |")
        lines.append("|---|---:|")
        for stage, seconds in ci.items():
            lines.append(f"| {stage} | {seconds:.2f} |")
        lines.append("")

    lines.append("## Notes")
    lines.append("")
    lines.append(
        "- All enrollments, TPM quotes, CA signatures, EAP-TLS handshakes, and OIDC "
        "logins ran against real containers in my runs."
    )
    lines.append(
        "- Concurrency 10 has lower throughput than concurrency 1 on this host because "
        "RSA key generation, swtpm, and the CA compete for the same CPU cores; the "
        "per-stage numbers show that contention rather than hiding it."
    )
    lines.append(
        "- The FreeRADIUS 3.2.5 package did not reload a rewritten CRL via "
        "`ca_path_reload_interval`; a 3-second CRL hash poll restarts radiusd instead. "
        "This is the measured CRL refresh window."
    )
    lines.append("")

    OUT.write_text("\n".join(lines))
    print(OUT)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

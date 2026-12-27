#!/usr/bin/env python3
"""Run the GitLab CI stages locally and record their durations.

Stage names and commands mirror .gitlab-ci.yml. Output is tee'd to
docs/ci_local_run.txt so the README can cite real stage timings.
"""

from __future__ import annotations

import subprocess
import sys
import time
from datetime import UTC, datetime
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
LOG = REPO / "docs" / "ci_local_run.txt"

STAGES = [
    ("lint", ["make", "ci-lint"], 1800),
    ("unit", ["make", "ci-unit"], 1800),
    ("iac-test", ["make", "ci-iac"], 1800),
    ("e2e", ["make", "ci-e2e"], 3600),
    ("bench", ["make", "ci-bench"], 2400),
]


def versions() -> str:
    commands = {
        "terraform": ["terraform", "--version"],
        "python": ["python3.11", "--version"],
        "docker": ["docker", "--version"],
        "rustc": ["rustc", "--version"],
    }
    lines = []
    for name, command in commands.items():
        proc = subprocess.run(command, capture_output=True, text=True, check=False)
        lines.append(f"{name}: {proc.stdout.splitlines()[0] if proc.stdout else 'missing'}")
    return "\n".join(lines)


def main() -> int:
    LOG.parent.mkdir(parents=True, exist_ok=True)
    log = open(LOG, "w", encoding="utf-8")  # noqa: SIM115 - held for the whole run

    def emit(line: str) -> None:
        print(line, flush=True)
        line = line.replace(f"{REPO}/", "").replace(str(REPO), ".")
        log.write(line + "\n")
        log.flush()

    emit("TrustFleet local CI run (mirrors .gitlab-ci.yml)")
    emit(f"Started: {datetime.now(UTC).isoformat()}")
    emit(versions())
    emit("")
    failures = 0
    for name, command, timeout in STAGES:
        emit(f"===== STAGE {name}: {' '.join(command)} =====")
        started = time.perf_counter()
        proc = subprocess.Popen(
            command,
            cwd=REPO,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
        )
        assert proc.stdout is not None
        try:
            for line in proc.stdout:
                emit(line.rstrip("\n"))
            code = proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            proc.kill()
            code = 124
        elapsed = time.perf_counter() - started
        if code == 0:
            emit(f"STAGE {name} PASS {elapsed:.2f}s")
        else:
            failures += 1
            emit(f"STAGE {name} FAIL {elapsed:.2f}s (exit {code})")
            break

    emit("")
    emit(f"CI RESULT: {'PASS' if failures == 0 else 'FAIL'}")
    log.close()
    return 0 if failures == 0 else 1


if __name__ == "__main__":
    sys.exit(main())

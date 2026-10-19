#!/usr/bin/env python3
"""Benchmark N full enrollments (nonce -> TPM quote -> attestation -> CSR signing).

Each benchmark worker gets its own throwaway container (and therefore its own
software TPM), so concurrency 10 is real parallel enrollment rather than ten
threads racing over one TPM. Containers are started before timing begins.
"""

from __future__ import annotations

import argparse
import json
import os
import platform
import statistics
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
RESULTS = REPO / "bench" / "results.json"
IMAGE = "trustfleet/node-ubuntu:0.1.0"
NETWORK = "trustfleet"
STAGES = ("nonce_ms", "quote_ms", "quote_verify_ms", "csr_sign_ms", "enroll_ms", "total_ms")


def sh(cmd: list[str], timeout: int = 300, check: bool = True) -> subprocess.CompletedProcess:
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, check=False)
    if check and proc.returncode != 0:
        raise RuntimeError(f"{' '.join(cmd)} failed: {proc.stderr[-1000:]}")
    return proc


def percentile(values: list[float], p: float) -> float:
    ordered = sorted(values)
    if len(ordered) == 1:
        return ordered[0]
    position = (len(ordered) - 1) * p / 100
    lower = int(position)
    upper = min(lower + 1, len(ordered) - 1)
    weight = position - lower
    return ordered[lower] * (1 - weight) + ordered[upper] * weight


def stage_stats(samples: list[dict]) -> dict[str, dict[str, float]]:
    result = {}
    for stage in STAGES:
        values = [float(sample[stage]) for sample in samples]
        result[stage] = {
            "p50": round(percentile(values, 50), 3),
            "p95": round(percentile(values, 95), 3),
            "max": round(max(values), 3),
            "mean": round(statistics.fmean(values), 3),
        }
    return result


class Worker:
    def __init__(self, level: int, index: int):
        self.level = level
        self.index = index
        self.name = f"tf-bench-{os.getpid()}-c{level}-w{index}"
        self.node_id = f"bench-c{level}-w{index}"
        self.created = False

    def start(self) -> None:
        sh(
            [
                "docker",
                "run",
                "-d",
                "--rm",
                "--network",
                NETWORK,
                "--name",
                self.name,
                "--entrypoint",
                "sleep",
                IMAGE,
                "infinity",
            ]
        )
        self.created = True
        sh(["docker", "exec", self.name, "mkdir", "-p", "/etc/trustfleet", "/tmp/tf-bench/pki"])
        root = REPO / "pki" / "state" / "offline" / "root.crt"
        sh(["docker", "cp", str(root), f"{self.name}:/etc/trustfleet/ca.crt"])
        sh(
            [
                "docker",
                "cp",
                str(REPO / "measurements" / "clean.txt"),
                f"{self.name}:/etc/trustfleet/measurements.txt",
            ]
        )
        sh(
            [
                "docker",
                "cp",
                str(REPO / "node_bootstrap" / "enroll.py"),
                f"{self.name}:/usr/local/bin/trustfleet-enroll.py",
            ]
        )
        config = {
            "node_id": self.node_id,
            "node_role": "worker",
            "control_plane_url": "https://edge:8443",
            "ca_url": "https://edge:8443",
            "ca_cert": "/etc/trustfleet/ca.crt",
            "measurements_file": "/etc/trustfleet/measurements.txt",
            "tpm_state_dir": "/tmp/tf-bench/tpm",
            "pki_dir": "/tmp/tf-bench/pki",
            "swtpm_port": 2321,
            "swtpm_ctrl_port": 2322,
            "renew_before_seconds": 21600,
        }
        config_path = REPO / "bench" / f".config-{self.name}.json"
        config_path.write_text(json.dumps(config))
        sh(["docker", "cp", str(config_path), f"{self.name}:/etc/trustfleet/node.json"])
        config_path.unlink()

    def enroll(self) -> dict:
        proc = sh(
            [
                "docker",
                "exec",
                self.name,
                "python3",
                "/usr/local/bin/trustfleet-enroll.py",
                "--config",
                "/etc/trustfleet/node.json",
                "--force",
            ],
            timeout=300,
        )
        for line in proc.stdout.splitlines():
            line = line.strip()
            if not line.startswith("{"):
                continue
            try:
                payload = json.loads(line)
            except json.JSONDecodeError:
                continue
            if payload.get("event") == "bench_enrollment":
                return payload
        raise RuntimeError(f"no bench_enrollment line in output:\n{proc.stdout}\n{proc.stderr}")

    def stop(self) -> None:
        if self.created:
            subprocess.run(["docker", "rm", "-f", self.name], capture_output=True, check=False)
            self.created = False


def run_level(total: int, concurrency: int) -> dict:
    per_worker = total // concurrency
    if per_worker * concurrency != total:
        raise SystemExit("N must be divisible by every concurrency level")
    workers = [Worker(concurrency, index) for index in range(concurrency)]
    samples: list[dict] = []
    try:
        for worker in workers:
            worker.start()
        # Warm-up (excluded from timing): first boot of swtpm/key generation.
        for worker in workers:
            worker.enroll()

        started = time.perf_counter()
        with ThreadPoolExecutor(max_workers=concurrency) as pool:
            futures = [pool.submit(run_worker, worker, per_worker) for worker in workers]
            for future in futures:
                samples.extend(future.result())
        wall = time.perf_counter() - started
    finally:
        for worker in workers:
            worker.stop()

    return {
        "workers": concurrency,
        "enrollments": len(samples),
        "wall_seconds": round(wall, 3),
        "throughput_per_sec": round(len(samples) / wall, 3),
        "stages": stage_stats(samples),
        "samples": samples,
    }


def run_worker(worker: Worker, count: int) -> list[dict]:
    return [worker.enroll() for _ in range(count)]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--n", type=int, default=50)
    parser.add_argument("--concurrency", default="1,10")
    parser.add_argument("--output", type=Path, default=RESULTS)
    args = parser.parse_args(argv)

    if args.n < 50:
        raise SystemExit("benchmark requires at least 50 enrollments")
    levels = [int(value) for value in args.concurrency.split(",") if value]

    if not (REPO / "pki" / "state" / "offline" / "root.crt").exists():
        raise SystemExit("run `make up` first: PKI and stack are required")
    sh(["docker", "inspect", IMAGE])

    results = {
        "generated_at": datetime.now(UTC).isoformat(),
        "n_per_level": args.n,
        "environment": {
            "host": platform.platform(),
            "machine": platform.machine(),
            "python": platform.python_version(),
            "docker": sh(["docker", "--version"]).stdout.strip(),
            "image": IMAGE,
            "network": NETWORK,
        },
        "levels": [],
    }
    for concurrency in levels:
        print(f"== concurrency {concurrency}: {args.n} enrollments", flush=True)
        level = run_level(args.n, concurrency)
        print(
            f"   throughput {level['throughput_per_sec']}/s, total p50 "
            f"{level['stages']['total_ms']['p50']}ms p95 {level['stages']['total_ms']['p95']}ms",
            flush=True,
        )
        results["levels"].append(level)

    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(results, indent=2) + "\n")
    print(f"wrote {args.output}")
    return 0


if __name__ == "__main__":
    sys.exit(main())

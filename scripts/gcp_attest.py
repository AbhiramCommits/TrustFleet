#!/usr/bin/env python3
"""Attestation with the virtual TPMs of real Google Cloud machines (after scripts/gcp_up.sh).

Writes docs/gcp_attestation.json. Needs PROJECT_ID, because it restarts node-2 without Secure
Boot in one step and puts it back afterwards.
"""

import json
import re
import statistics
import subprocess
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
ENROLL = "sudo python3 /usr/local/bin/trustfleet-enroll.py --config /etc/trustfleet/node.json"
AGENT = "sudo trustfleet-agent --config /etc/trustfleet/agent.json --once"
GRUB = "/boot/efi/EFI/ubuntu/grubx64.efi"
results: dict = {}


def bash(script: str, check: bool = True) -> str:
    proc = subprocess.run(
        ["bash", "-c", f"set -eo pipefail; . scripts/gcp_env.sh; {script}"],
        cwd=ROOT,
        capture_output=True,
        text=True,
    )
    if check and proc.returncode:
        raise SystemExit(f"{script}\n{proc.stdout}{proc.stderr}")
    return proc.stdout + proc.stderr


def on(machine: str, command: str, check: bool = True) -> str:
    return bash(f"remote {machine} '{command}'", check)


def outcome(output: str) -> str:
    found = re.search(r"^(ISSUED|REJECTED_\w+)", output, re.M)
    if not found:
        raise SystemExit(f"no outcome in:\n{output}")
    return found[1]


def record(name: str, got: str, expected: str, **extra: object) -> None:
    results[name] = {"outcome": got, **extra}
    print(f"{'ok ' if got == expected else 'BAD'} {name}: {got} {extra or ''}", flush=True)
    if got != expected:
        raise SystemExit(f"expected {expected}")


def event(output: str, name: str) -> dict:
    return next(
        json.loads(line) for line in output.splitlines() if line.startswith('{"') and name in line
    )


def wait_for_node() -> None:
    for _ in range(40):
        if "up" in on("node-2", "test -c /dev/tpmrm0 && echo up", check=False):
            return
        time.sleep(3)
    raise SystemExit("node-2 did not come back")


def reboot() -> None:
    on("node-2", "sudo sync; sudo reboot", check=False)
    time.sleep(15)
    wait_for_node()


def boot(secure: bool) -> None:
    """Stop and start node-2 with or without Secure Boot."""
    nodes = json.dumps({"node-1": {"secure_boot": True}, "node-2": {"secure_boot": secure}})
    tf = "terraform -chdir=terraform/envs/gcp"
    bash(
        f"{tf} apply -auto-approve -input=false -var 'nodes={nodes}'; {tf} refresh -var 'nodes={nodes}'"
    )
    bash(f"{tf} output -json > runtime/gcp/machines.json")
    wait_for_node()


def control_plane(registry: bool) -> None:
    setting = "" if registry else "TF_AK_REGISTRY= "
    on("control", f"cd tf && {setting}docker compose up -d --wait control-plane")
    on("control", "cd tf && docker compose restart edge && sleep 2")


def main() -> None:
    golden = json.loads((ROOT / "runtime/gcp/golden_pcrs.json").read_text())

    for node in ("node-1", "node-2"):
        out = on(node, f"{ENROLL} --force", check=False)
        record(
            f"genuine boot, {node}",
            outcome(out),
            "ISSUED",
            elapsed_ms=event(out, "enrollment_issued")["elapsed_ms"],
        )
        chain = "sudo openssl verify -CAfile /etc/trustfleet/ca.crt -untrusted {0}/chain.pem {0}/node.crt"
        assert "OK" in on(node, chain.format("/var/lib/trustfleet/pki"))
        assert "HEARTBEAT_OK" in on(node, AGENT)

    runs = on("node-1", f"for i in $(seq 20); do {ENROLL} --force 2>/dev/null; done")
    timings = [json.loads(x) for x in runs.splitlines() if "bench_enrollment" in x]
    assert len(timings) == 20
    results["timings_ms"] = {"enrollments": 20} | {
        key: {
            "p50": round(statistics.median(t[key] for t in timings), 1),
            "p95": round(sorted(t[key] for t in timings)[18], 1),
        }
        for key in ("quote_ms", "quote_verify_ms", "csr_sign_ms", "enroll_ms", "total_ms")
    }
    print(json.dumps(results["timings_ms"]))

    steal = "sed s/node-2/node-1/ /etc/trustfleet/node.json | sudo tee /tmp/steal.json >/dev/null; "
    out = on(
        "node-2", steal + ENROLL.replace("/etc/trustfleet/node", "/tmp/steal") + " --force", False
    )
    record("node-2 asks for node-1's certificate", outcome(out), "REJECTED_AK_UNKNOWN")

    fake = "sudo rm -rf /tmp/fake; sudo python3 /usr/local/bin/fake_tpm.py "
    fake += "/usr/local/bin/trustfleet-enroll.py /etc/trustfleet/node.json"
    on("node-2", "sudo cp /etc/trustfleet/agent.json /tmp/agent.keep")
    control_plane(registry=False)
    out = on("node-2", fake, False)
    same = event(out, "replayed")["pcrs_equal_real_tpm"]
    record(
        "software TPM replays the boot log, key not checked",
        outcome(out),
        "ISSUED",
        pcrs_equal=same,
    )
    control_plane(registry=True)
    out = on("node-2", fake, False)
    same = event(out, "replayed")["pcrs_equal_real_tpm"]
    record(
        "software TPM replays the boot log, key checked",
        outcome(out),
        "REJECTED_AK_UNKNOWN",
        pcrs_equal=same,
    )
    on("node-2", "sudo cp /tmp/agent.keep /etc/trustfleet/agent.json")

    reboot()
    record("ordinary reboot", outcome(on("node-2", f"{ENROLL} --force", False)), "ISSUED")

    def refused(name: str) -> dict:
        out = on("node-2", f"{ENROLL} --force", False)
        now = event(out, "enrollment_rejected")["pcrs"]
        changed = [int(i) for i in golden if now[i] != golden[i]]
        record(name, outcome(out), "REJECTED_PCR_MISMATCH", changed_pcrs=changed)
        return now

    boot(secure=False)
    unsigned = refused("Secure Boot turned off")
    edit = "sudo cp {0} {0}.keep && sudo sed -i s/DOS.mode/DOS.mobe/ {0} && sudo cmp -l {0} {0}.keep | wc -l"
    edited = int(on("node-2", edit.format(GRUB)).split()[-1])
    reboot()
    now = refused(f"Secure Boot off, {edited} bytes of the boot loader changed")
    # Compare with the step before, because turning Secure Boot off already changes these PCRs.
    by_edit = [int(i) for i in golden if now[i] != unsigned[i]]
    results["PCRs changed by the boot loader edit alone"] = by_edit
    print("changed by the edit alone:", by_edit)
    assert by_edit == [4]
    on("node-2", f"sudo mv {GRUB}.keep {GRUB} && sudo sync")
    boot(secure=True)
    record("both changes undone", outcome(on("node-2", f"{ENROLL} --force", False)), "ISSUED")
    assert "HEARTBEAT_OK" in on("node-2", AGENT)

    serial = json.loads(on("node-1", "sudo cat /var/lib/trustfleet/pki/last-enrollment.json"))[
        "serial"
    ]
    revoke = (
        "cd tf && . ./.env && curl -fsS -X POST localhost:8000/v1/revoke "
        '-H "x-operator-token: $TF_OPERATOR_TOKEN" -H "content-type: application/json" '
        f'-d "{{\\"serial\\":\\"{serial}\\",\\"reason\\":\\"key_compromise\\"}}"'
    )
    on("control", revoke)
    out = on("node-1", AGENT, check=False)
    code = re.search(r"REJECTED_\w+", out)
    record("node-1 after revocation", code[0] if code else out, "REJECTED_REVOKED")

    results["expected_pcrs"] = golden
    results["setup"] = "Google Cloud e2-small, Ubuntu 24.04 (v20261222), Secure Boot and vTPM"
    (ROOT / "docs/gcp_attestation.json").write_text(json.dumps(results, indent=2) + "\n")


if __name__ == "__main__":
    main()

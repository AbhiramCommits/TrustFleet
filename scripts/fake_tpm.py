#!/usr/bin/env python3
"""Attack test, run on a node: enroll with a software TPM that replays the real boot log.

Every PCR is a hash chain over the boot log, and the log is readable. Extending the same
digests into swtpm therefore gives the same PCR values as a genuine boot. Only the check of
the attestation key can tell the two apart.

usage: fake_tpm.py ENROLL_SCRIPT CONFIG
"""

import importlib.util
import json
import re
import subprocess
import sys
from pathlib import Path

BOOT_LOG = "/sys/kernel/security/tpm0/binary_bios_measurements"


def boot_digests() -> list[tuple[int, str]]:
    log = subprocess.run(
        ["tpm2_eventlog", BOOT_LOG], capture_output=True, text=True, check=True
    ).stdout
    digests = []
    for event in re.split(r"\n- EventNum:", log)[1:]:
        pcr = int(re.search(r"PCRIndex: (\d+)", event)[1])
        kind = re.search(r"EventType: (\w+)", event)[1]
        digest = re.search(r'AlgorithmId: sha256\s+Digest: "([0-9a-f]{64})"', event)
        if digest and kind != "EV_NO_ACTION":  # that type is a note, not a measurement
            digests.append((pcr, digest[1]))
    return digests


def main() -> int:
    spec = importlib.util.spec_from_file_location("enroll", sys.argv[1])
    enroll = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(enroll)
    cfg = json.loads(Path(sys.argv[2]).read_text())
    real = enroll.read_pcrs({**cfg, "tpm": "device"})
    cfg.update(tpm="swtpm", tpm_state_dir="/tmp/fake/tpm", pki_dir="/tmp/fake/pki")
    cfg.update(swtpm_port=2321, swtpm_ctrl_port=2322)

    def replay(cfg: dict, _measurements: Path) -> dict[str, str]:
        for pcr, digest in boot_digests():
            if pcr in enroll.PCRS:
                enroll.tpm(cfg, "pcrextend", f"{pcr}:sha256={digest}")
        fake = enroll.read_pcrs(cfg)
        print(json.dumps({"event": "replayed", "pcrs_equal_real_tpm": fake == real}))
        return fake

    enroll.extend_pcrs = replay
    try:
        return enroll.enroll(cfg, force=True)
    finally:
        pid = Path("/tmp/fake/tpm/swtpm.pid")
        if pid.exists():
            subprocess.run(["kill", pid.read_text()], check=False)


if __name__ == "__main__":
    raise SystemExit(main())

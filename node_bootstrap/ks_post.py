#!/usr/bin/env python3
"""Execute the %post section of a Kickstart file.

Containers are not installed by Anaconda, so the on-prem Fedora stand-in runs
the *same rendered Kickstart* through this small, auditable executor. It parses
the %post block and runs it with bash. It intentionally rejects scripts with no
%post instead of silently succeeding.
"""

from __future__ import annotations

import argparse
import subprocess
import sys
from pathlib import Path


def extract_post(kickstart: str) -> str:
    """Return the body of the first %post ... %end block."""
    lines = kickstart.splitlines()
    body: list[str] = []
    in_post = False
    for line in lines:
        stripped = line.strip()
        if not in_post and stripped.startswith("%post"):
            in_post = True
            continue
        if in_post and stripped == "%end":
            return "\n".join(body) + "\n"
        if in_post:
            body.append(line)
    if in_post:
        raise ValueError("unterminated %post section")
    raise ValueError("no %post section found")


def run_post(kickstart_path: Path) -> int:
    script = extract_post(kickstart_path.read_text())
    proc = subprocess.run(["/bin/bash", "-e", "-c", script], check=False)
    return proc.returncode


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("kickstart", type=Path)
    args = parser.parse_args()
    if not args.kickstart.exists():
        print(f"kickstart not found: {args.kickstart}", file=sys.stderr)
        return 2
    rc = run_post(args.kickstart)
    status = Path("/var/lib/trustfleet/ks-post.status")
    status.parent.mkdir(parents=True, exist_ok=True)
    status.write_text(f"exit={rc}\n")
    return rc


if __name__ == "__main__":
    raise SystemExit(main())

#!/usr/bin/env python3
"""Embed a build stamp into version.py at release time.

Printed at startup, written into every report and manifest, and into the header
comment of every script installed on a target. When a host is behaving oddly, the
first question is always "which build is actually on it", and this is how that
gets answered in one command instead of an afternoon.
"""

from __future__ import annotations

import datetime
import pathlib
import re
import subprocess
import sys

TARGETS = [
    pathlib.Path("linux_motd/version.py"),
]


def git(*args: str) -> str:
    try:
        out = subprocess.run(
            ["git", *args], capture_output=True, text=True, check=False, timeout=5
        )
        return out.stdout.strip() if out.returncode == 0 else ""
    except (OSError, subprocess.SubprocessError):
        return ""


def main() -> int:
    describe = git("describe", "--always", "--dirty", "--tags") or "nogit"
    when = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    stamp = f"{when}+{describe}"

    changed = 0
    for target in TARGETS:
        if not target.exists():
            print(f"skip {target}: not found", file=sys.stderr)
            continue
        text = target.read_text(encoding="utf-8")
        new_text, count = re.subn(
            r'^BUILD_STAMP = ".*"$',
            f'BUILD_STAMP = "{stamp}"',
            text,
            flags=re.MULTILINE,
        )
        if count == 0:
            print(f"error: no BUILD_STAMP line in {target}", file=sys.stderr)
            return 1
        target.write_text(new_text, encoding="utf-8")
        changed += 1
        print(f"stamped {target}: {stamp}")

    if changed == 0:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

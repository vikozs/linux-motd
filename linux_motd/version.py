"""Version and build stamp.

Printed at startup, written into every report, every backup manifest, and the
header comment of every script installed on a target. Stale-install confusion is
a solved problem in this codebase; keep it solved.
"""

from __future__ import annotations

import os
import subprocess

__version__ = "1.0.0"

# Replaced literally at release time by scripts/stamp.py. Do not reformat.
BUILD_STAMP = "@BUILD_STAMP@"

CACHE_VERSION = 1  # bump when facts.env changes shape
INSTALL_SCHEMA = 1  # bump when on-target layout changes


def build_stamp() -> str:
    if not BUILD_STAMP.startswith("@"):
        return BUILD_STAMP

    here = os.path.dirname(os.path.abspath(__file__))
    try:
        out = subprocess.run(
            ["git", "-C", here, "describe", "--always", "--dirty", "--tags"],
            capture_output=True,
            text=True,
            timeout=2,
            check=False,
        )
        if out.returncode == 0 and out.stdout.strip():
            return f"dev+{out.stdout.strip()}"
    except (OSError, subprocess.SubprocessError):
        pass
    return "dev"


def version_string() -> str:
    return f"linux-motd {__version__} ({build_stamp()})"

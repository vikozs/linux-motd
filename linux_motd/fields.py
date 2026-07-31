"""The field registry.

Every value a template may reference is declared here exactly once, with:

  cost      how expensive it is to produce, which decides fast path vs slow path
  var       the POSIX shell variable the on-target renderer populates
  issue_ok  whether it may appear in /etc/issue or /etc/issue.net

The issue_ok flag is the mechanism that keeps reconnaissance out of the pre-auth
banner. It is enforced at template load time, not at render time: a template that
references a forbidden field fails to load rather than rendering a blank.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, Optional

# Cost classes.
FAST = "fast"  # /proc, /etc/os-release, cheap. Safe to run at every login.
SLOW = "slow"  # package manager, systemd. Timer only, read from cache at login.
META = "meta"  # supplied by the control node from inventory. No target cost.


@dataclass(frozen=True)
class Field:
    name: str
    var: str
    cost: str
    issue_ok: bool = False
    threshold: Optional[str] = None  # key in config.thresholds for the warn filter
    numeric: bool = False
    description: str = ""


def _f(name: str, cost: str, **kw) -> Field:
    var = "LM_" + name.replace(".", "_").upper()
    return Field(name=name, var=var, cost=cost, **kw)


_FIELDS = [
    # -- identity -----------------------------------------------------------
    _f("host.fqdn", FAST, description="Fully qualified hostname"),
    _f("host.short", FAST, description="Short hostname"),
    _f("host.ip4", FAST, description="Primary global IPv4 address"),
    _f("host.ip4_all", FAST, description="All global IPv4 addresses"),
    _f("host.ip6_all", FAST, description="All global IPv6 addresses"),
    _f("host.virt", FAST, description="Virtualisation platform, or 'metal'"),
    _f("host.serial", FAST, description="DMI product name or serial"),
    _f("os.pretty", FAST, description="PRETTY_NAME from /etc/os-release"),
    _f("os.family", FAST, description="rhel | debian | suse | unknown"),
    _f("os.version_id", FAST, description="VERSION_ID from /etc/os-release"),
    _f("os.kernel", FAST, description="uname -r"),
    _f("os.arch", FAST, description="uname -m"),
    # -- live state ---------------------------------------------------------
    _f("sys.uptime", FAST, description="Human-formatted uptime"),
    _f("sys.uptime_secs", FAST, numeric=True, description="Uptime in seconds"),
    _f("sys.load1", FAST, numeric=True, threshold="load_per_core"),
    _f("sys.load5", FAST, numeric=True),
    _f("sys.load15", FAST, numeric=True),
    _f("sys.cores", FAST, numeric=True, description="Online CPU count"),
    _f("sys.load_per_core", FAST, numeric=True, threshold="load_per_core"),
    _f("sys.mem_used", FAST, description="Used memory, human units"),
    _f("sys.mem_total", FAST, description="Total memory, human units"),
    _f("sys.mem_pct", FAST, numeric=True, threshold="mem_pct"),
    _f("sys.swap_used", FAST),
    _f("sys.swap_total", FAST),
    _f("sys.swap_pct", FAST, numeric=True, threshold="mem_pct"),
    _f("sys.users", FAST, numeric=True, description="Logged-in user count"),
    _f("disk.root_used", FAST),
    _f("disk.root_total", FAST),
    _f("disk.root_pct", FAST, numeric=True, threshold="disk_pct"),
    _f("disk.mounts", FAST, description="Configured extra mounts (list)"),
    # -- cached, slow path --------------------------------------------------
    _f("pkg.updates", SLOW, numeric=True, threshold="updates_warn"),
    _f("pkg.security_updates", SLOW, numeric=True, threshold="security_updates_warn"),
    _f("pkg.reboot_required", SLOW, description="1 when a reboot is pending"),
    _f("svc.failed_units", SLOW, numeric=True),
    _f("svc.failed_list", SLOW, description="Comma-separated failed unit names"),
    _f("audit.last_run", SLOW, description="Date of the last linux-audit run"),
    _f("audit.pass", SLOW, numeric=True),
    _f("audit.fail", SLOW, numeric=True),
    _f("audit.profile", SLOW),
    _f("harden.last_run", SLOW),
    _f("harden.profile", SLOW),
    # -- meta ---------------------------------------------------------------
    # issue_ok is granted only here, and not to build_stamp or tool_version,
    # which identify tooling to an unauthenticated viewer.
    _f("meta.environment", META, issue_ok=True),
    _f("meta.owner_team", META, issue_ok=True),
    _f("meta.classification", META, issue_ok=True),
    _f("meta.support_contact", META, issue_ok=True),
    _f("meta.ticket_url", META, issue_ok=True),
    _f("meta.change_freeze", META, issue_ok=True),
    _f("meta.cache_age", META),
    _f("meta.cache_stale", META),
    _f("meta.tool_version", META),
    _f("meta.build_stamp", META),
    _f("meta.rendered_at", META),
]

REGISTRY: Dict[str, Field] = {f.name: f for f in _FIELDS}

# Fields that are lists and may therefore be the subject of an {{# each }} loop.
# Each entry maps the loop alias suffix to its position in the pipe-delimited
# record the renderer writes.
LIST_FIELDS: Dict[str, tuple] = {
    "disk.mounts": ("path", "used", "total", "pct"),
}

# Sub-fields of loop records that carry a threshold.
LIST_THRESHOLDS: Dict[str, str] = {
    "disk.mounts.pct": "disk_pct",
}


def get(name: str) -> Optional[Field]:
    return REGISTRY.get(name)


def is_meta_var(name: str) -> bool:
    """True for meta.* keys, including operator-supplied inventory vars.

    Unknown meta.* names are allowed because operators add their own under
    inventory `vars`. Unknown names in any other namespace are not.
    """
    return name.startswith("meta.")


def known(name: str) -> bool:
    return name in REGISTRY or is_meta_var(name)


def slow_fields() -> Dict[str, Field]:
    return {n: f for n, f in REGISTRY.items() if f.cost == SLOW}


def fast_fields() -> Dict[str, Field]:
    return {n: f for n, f in REGISTRY.items() if f.cost == FAST}


def shell_var(name: str) -> str:
    field = REGISTRY.get(name)
    if field:
        return field.var
    if is_meta_var(name):
        # meta.owner_team -> LM_META_OWNER_TEAM
        return "LM_" + name.replace(".", "_").upper()
    raise KeyError(name)

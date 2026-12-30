"""Operator-side configuration.

Never contains passwords. Unknown keys are rejected rather than ignored, because
a misspelled safety setting that silently does nothing is worse than a crash.
"""

from __future__ import annotations

import math
import os
import posixpath
import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Mapping, Optional, Tuple

import yaml

from .errors import ConfigError

DURATION_RE = re.compile(r"^(\d+)\s*(s|m|h|d)$")

# These paths end up in scripts that root runs, so they stay plain.
PATH_RE = re.compile(r"/[A-Za-z0-9._+@:-]+(?:/[A-Za-z0-9._+@:-]+)*|/")
FILE_NAME_RE = re.compile(r"[A-Za-z0-9_][A-Za-z0-9._-]*")

# Directories that belong to the system. Ours has to be a directory of its own.
SHARED_DIRS = {
    "/etc/cron.d", "/etc/default", "/etc/motd.d", "/etc/pam.d", "/etc/profile.d",
    "/etc/security", "/etc/ssh", "/etc/sysconfig", "/etc/systemd", "/etc/update-motd.d",
    "/usr/bin", "/usr/lib", "/usr/lib64", "/usr/libexec", "/usr/local", "/usr/sbin",
    "/usr/share", "/usr/local/bin", "/usr/local/etc", "/usr/local/lib", "/usr/local/sbin",
    "/var/backups", "/var/cache", "/var/lib", "/var/lock", "/var/log", "/var/mail",
    "/var/opt", "/var/run", "/var/spool", "/var/www",
}
# Anyone can create files here, or the content does not survive a reboot.
UNSAFE_ROOTS = ("/tmp", "/var/tmp", "/dev", "/proc", "/sys", "/run", "/var/run", "/home")


def _parse_duration(value: Any, key: str) -> int:
    """Accept 30m, 2h, 90s, or a bare integer meaning seconds."""
    if isinstance(value, int) and not isinstance(value, bool):
        return value
    if isinstance(value, str):
        match = DURATION_RE.match(value.strip())
        if match:
            amount, unit = int(match.group(1)), match.group(2)
            return amount * {"s": 1, "m": 60, "h": 3600, "d": 86400}[unit]
    raise ConfigError(f"{key}: expected a duration like 30m, 2h, 90s; got {value!r}")


@dataclass
class SSHConfig:
    concurrency: int = 10
    timeout: int = 30
    connect_retries: int = 2
    known_hosts: str = "strict"  # strict | accept-new | ignore
    keepalive: int = 15


@dataclass
class SudoConfig:
    method: str = "sudo"  # sudo | doas | none
    staged_dir: str = "/tmp"


@dataclass
class SafetyConfig:
    backup_dir: str = "/var/backups/linux-motd"
    keep_backups: int = 5
    require_free_kb: int = 10240
    verify_after_write: bool = True
    rollback_on_partial: bool = True
    refuse_if_foreign_managed: bool = True
    disable_distro_motd_scripts: bool = True
    restore_distro_modes_on_remove: bool = True
    warn_on_mode_drift: bool = True


@dataclass
class IssueConfig:
    enabled: bool = False
    template: str = "./issue.tmpl"
    paths: List[str] = field(default_factory=lambda: ["/etc/issue", "/etc/issue.net"])
    # Shown before login, so they do not name the tool.
    sentinel_begin: str = "# BEGIN managed block"
    sentinel_end: str = "# END managed block"
    adopt_unmanaged: bool = False
    required_phrases: List[str] = field(default_factory=list)
    escape_backslashes: bool = True
    manage_mode: bool = False
    report_effective_banner: bool = True


@dataclass
class InstallConfig:
    render_path: str = "/usr/local/sbin/linux-motd-render"
    refresh_path: str = "/usr/local/sbin/linux-motd-refresh"
    conf_dir: str = "/etc/linux-motd"
    cache_dir: str = "/var/cache/linux-motd"
    hook: str = "auto"  # auto | pam | profile | both
    refresh_interval: int = 1800
    refresh_splay: int = 300
    stale_after: int = 7200
    scheduler: str = "auto"  # auto | systemd | cron
    profile_name: str = "zz-linux-motd.sh"
    motd_d_name: str = "50-linux-motd"
    update_motd_name: str = "99-linux-motd"


@dataclass
class RenderConfig:
    color: str = "auto"  # auto | always | never
    markers: bool = True
    max_render_ms: int = 100


@dataclass
class Config:
    ssh: SSHConfig = field(default_factory=SSHConfig)
    sudo: SudoConfig = field(default_factory=SudoConfig)
    safety: SafetyConfig = field(default_factory=SafetyConfig)
    issue: IssueConfig = field(default_factory=IssueConfig)
    install: InstallConfig = field(default_factory=InstallConfig)
    render: RenderConfig = field(default_factory=RenderConfig)
    fields: Dict[str, Any] = field(default_factory=dict)
    thresholds: Dict[str, float] = field(default_factory=dict)
    path: Optional[str] = None


DEFAULT_FIELDS: Dict[str, Any] = {
    "hostname_fqdn": True,
    "primary_ip": True,
    "all_ips": True,
    "os_pretty": True,
    "kernel": True,
    "arch": True,
    "virt": True,
    "uptime": True,
    "loadavg": True,
    "memory": True,
    "swap": "auto",
    "root_disk": True,
    "extra_mounts": [],
    "logged_in_users": True,
    "pending_updates": True,
    "security_updates": True,
    "reboot_required": True,
    "failed_units": True,
    "audit_summary": True,
    "harden_summary": True,
    "cache_age": True,
}

# Template fields each toggle switches off. Everything is on by default, because
# the template already decides what is shown.
TOGGLED_FIELDS: Dict[str, Tuple[str, ...]] = {
    "hostname_fqdn": ("host.fqdn",),
    "primary_ip": ("host.ip4",),
    "all_ips": ("host.ip4_all", "host.ip6_all"),
    "os_pretty": ("os.pretty",),
    "kernel": ("os.kernel",),
    "arch": ("os.arch",),
    "virt": ("host.virt",),
    "uptime": ("sys.uptime", "sys.uptime_secs"),
    "loadavg": ("sys.load1", "sys.load5", "sys.load15", "sys.load_per_core"),
    "memory": ("sys.mem_used", "sys.mem_total", "sys.mem_pct"),
    "swap": ("sys.swap_used", "sys.swap_total", "sys.swap_pct"),
    "root_disk": ("disk.root_used", "disk.root_total", "disk.root_pct"),
    "logged_in_users": ("sys.users",),
    "pending_updates": ("pkg.updates",),
    "security_updates": ("pkg.security_updates",),
    "reboot_required": ("pkg.reboot_required",),
    "failed_units": ("svc.failed_units", "svc.failed_list"),
    "audit_summary": ("audit.last_run", "audit.pass", "audit.fail", "audit.profile"),
    "harden_summary": ("harden.last_run", "harden.profile"),
    "cache_age": ("meta.cache_age", "meta.cache_stale"),
}

DEFAULT_THRESHOLDS: Dict[str, float] = {
    "disk_pct": 85,
    "mem_pct": 90,
    "load_per_core": 1.5,
    "updates_warn": 1,
    "security_updates_warn": 1,
}

# Settings that were accepted but never did anything. The value that example files
# carry is still allowed; any other one asks for something that would not happen.
_RETIRED = {
    ("sudo", "prompt_pattern"): (r"\[sudo\] password", "sudo is told not to prompt"),
    ("issue", "manage_sshd_banner"): (False, "linux-harden owns the Banner directive"),
    ("render", "width"): (80, "the template decides the width"),
    ("render", "utf8"): ("auto", "the template decides which characters are used"),
    ("thresholds", "cache_stale_hours"): (2, "set install.stale_after instead"),
}

_SECTIONS = {
    "ssh": SSHConfig,
    "sudo": SudoConfig,
    "safety": SafetyConfig,
    "issue": IssueConfig,
    "install": InstallConfig,
    "render": RenderConfig,
}

_DURATION_KEYS = {
    ("install", "refresh_interval"),
    ("install", "refresh_splay"),
    ("install", "stale_after"),
}

_ENUMS = {
    ("ssh", "known_hosts"): {"strict", "accept-new", "ignore"},
    ("sudo", "method"): {"sudo", "doas", "none"},
    ("install", "hook"): {"auto", "pam", "profile", "both"},
    ("install", "scheduler"): {"auto", "systemd", "cron"},
    ("render", "color"): {"auto", "always", "never"},
}


def load_config(path: Optional[str]) -> Config:
    if path is None:
        cfg = _from_mapping({})
        cfg.path = None
        return cfg
    if not os.path.exists(path):
        raise ConfigError(f"config not found: {path}")
    try:
        with open(path, encoding="utf-8") as handle:
            raw = yaml.safe_load(handle) or {}
    except yaml.YAMLError as exc:
        raise ConfigError(f"{path}: invalid YAML: {exc}") from exc
    if not isinstance(raw, dict):
        raise ConfigError(f"{path}: top level must be a mapping")
    cfg = _from_mapping(raw, origin=path)
    cfg.path = path
    return cfg


def _from_mapping(raw: Mapping[str, Any], origin: str = "<defaults>") -> Config:
    version = raw.get("version", 1)
    if version != 1:
        raise ConfigError(f"{origin}: unsupported config version {version!r}")

    allowed_top = set(_SECTIONS) | {"version", "fields", "thresholds"}
    unknown = set(raw) - allowed_top
    if unknown:
        raise ConfigError(
            f"{origin}: unknown top-level key(s): {', '.join(sorted(unknown))}. "
            f"Known: {', '.join(sorted(allowed_top))}"
        )

    cfg = Config()

    for section, cls in _SECTIONS.items():
        block = raw.get(section) or {}
        if not isinstance(block, dict):
            raise ConfigError(f"{origin}: '{section}' must be a mapping")
        block = _without_retired(section, block, origin)
        target = getattr(cfg, section)
        valid = {f.name for f in cls.__dataclass_fields__.values()}
        unknown_keys = set(block) - valid
        if unknown_keys:
            raise ConfigError(
                f"{origin}: unknown key(s) in '{section}': "
                f"{', '.join(sorted(unknown_keys))}. Known: {', '.join(sorted(valid))}"
            )
        for key, value in block.items():
            if (section, key) in _DURATION_KEYS:
                value = _parse_duration(value, f"{section}.{key}")
            _check_type(value, getattr(cls(), key), f"{origin}: {section}.{key}")
            enum = _ENUMS.get((section, key))
            if enum and value not in enum:
                raise ConfigError(
                    f"{origin}: {section}.{key} must be one of "
                    f"{', '.join(sorted(enum))}, got {value!r}"
                )
            setattr(target, key, value)

    cfg.fields = dict(DEFAULT_FIELDS)
    cfg.fields.update(check_fields(raw.get("fields") or {}, origin))

    cfg.thresholds = dict(DEFAULT_THRESHOLDS)
    cfg.thresholds.update(check_thresholds(raw.get("thresholds") or {}, origin))

    validate_config(cfg, origin)
    return cfg


def _without_retired(section: str, block: Mapping[str, Any], origin: str) -> Dict[str, Any]:
    kept = {}
    for key, value in block.items():
        if (section, key) not in _RETIRED:
            kept[key] = value
            continue
        harmless, reason = _RETIRED[(section, key)]
        if value != harmless:
            raise ConfigError(
                f"{origin}: {section}.{key} has no effect ({reason}). Remove it."
            )
    return kept


def _check_type(value: Any, default: Any, where: str) -> None:
    if isinstance(default, bool):
        good, expected = isinstance(value, bool), "true or false"
    elif isinstance(default, int):
        good = isinstance(value, int) and not isinstance(value, bool)
        expected = "a whole number"
    elif isinstance(default, list):
        good = isinstance(value, list) and all(isinstance(v, str) for v in value)
        expected = "a list of strings"
    else:
        good, expected = isinstance(value, str), "a string"
    if not good:
        raise ConfigError(f"{where} must be {expected}, got {value!r}")


def check_thresholds(block: Any, origin: str) -> Dict[str, float]:
    """Validate thresholds, from the config file or from one inventory host.

    They are written into a script that root runs, so nothing but numbers passes.
    """
    if not isinstance(block, dict):
        raise ConfigError(f"{origin}: thresholds must be a mapping")
    checked = {}
    for key, value in _without_retired("thresholds", block, origin).items():
        if key not in DEFAULT_THRESHOLDS:
            raise ConfigError(
                f"{origin}: unknown threshold {key!r}. "
                f"Known: {', '.join(sorted(DEFAULT_THRESHOLDS))}"
            )
        if (not isinstance(value, (int, float)) or isinstance(value, bool)
                or not math.isfinite(value)):
            raise ConfigError(f"{origin}: threshold {key} must be a number")
        checked[key] = float(value)
    return checked


def plain_path(value: Any) -> bool:
    """An absolute path without spaces, quotes or '..'."""
    return (isinstance(value, str) and PATH_RE.fullmatch(value) is not None
            and ".." not in value.split("/"))


def check_fields(block: Any, origin: str) -> Dict[str, Any]:
    """Validate field toggles, from the config file or from one inventory host."""
    if not isinstance(block, dict):
        raise ConfigError(f"{origin}: fields must be a mapping")
    for key, value in block.items():
        if key not in DEFAULT_FIELDS:
            raise ConfigError(
                f"{origin}: unknown field toggle {key!r}. "
                f"Known: {', '.join(sorted(DEFAULT_FIELDS))}"
            )
        # A quoted "false" is a non-empty string, so it would switch the field on.
        if key == "extra_mounts":
            if not isinstance(value, list) or not all(plain_path(v) for v in value):
                raise ConfigError(
                    f"{origin}: fields.extra_mounts must be a list of absolute paths "
                    f"without spaces or quotes, got {value!r}"
                )
        elif value != "auto" and not isinstance(value, bool):
            raise ConfigError(f"{origin}: fields.{key} must be true, false or auto")
    return dict(block)


def validate_config(cfg: Config, origin: str = "settings") -> None:
    """Checked after loading, and again once the command line changed something."""
    for section, key, least in (
        ("ssh", "concurrency", 1), ("ssh", "timeout", 1), ("ssh", "connect_retries", 0),
        ("ssh", "keepalive", 0), ("safety", "require_free_kb", 0),
        ("install", "refresh_interval", 60), ("install", "refresh_splay", 0),
        ("render", "max_render_ms", 0),
    ):
        if getattr(getattr(cfg, section), key) < least:
            raise ConfigError(f"{origin}: {section}.{key} must be at least {least}")
    if cfg.safety.keep_backups < 1:
        raise ConfigError(
            f"{origin}: safety.keep_backups must be at least 1. "
            "Pruning must never remove the only backup."
        )
    if cfg.install.refresh_splay >= cfg.install.refresh_interval:
        raise ConfigError(
            f"{origin}: install.refresh_splay must be shorter than refresh_interval, "
            "otherwise runs can overlap unpredictably."
        )
    if cfg.install.stale_after <= cfg.install.refresh_interval:
        raise ConfigError(
            f"{origin}: install.stale_after must exceed refresh_interval, otherwise "
            "the cache is reported stale between every scheduled run."
        )
    if cfg.install.scheduler == "cron" and cron_schedule(cfg.install.refresh_interval) is None:
        raise ConfigError(f"{origin}: {CRON_LIMIT}")
    for path in cfg.issue.paths:
        if not path.startswith("/"):
            raise ConfigError(f"{origin}: issue.paths entries must be absolute: {path}")
        if not plain_path(path):
            raise ConfigError(f"{origin}: issue.paths has an unusable entry: {path!r}")
    if cfg.issue.sentinel_begin == cfg.issue.sentinel_end:
        raise ConfigError(f"{origin}: issue sentinels must differ")
    for mark in (cfg.issue.sentinel_begin, cfg.issue.sentinel_end):
        if not mark.strip() or "\n" in mark:
            raise ConfigError(f"{origin}: issue sentinels must be one non-empty line each")
    for attr in ("render_path", "refresh_path", "conf_dir", "cache_dir"):
        value = getattr(cfg.install, attr)
        _check_install_path(value, f"{origin}: install.{attr}")
    _check_install_path(cfg.safety.backup_dir, f"{origin}: safety.backup_dir")
    if not plain_path(cfg.sudo.staged_dir):
        raise ConfigError(f"{origin}: sudo.staged_dir must be an absolute path without spaces")
    for attr in ("profile_name", "motd_d_name", "update_motd_name"):
        value = getattr(cfg.install, attr)
        if not FILE_NAME_RE.fullmatch(value):
            raise ConfigError(f"{origin}: install.{attr} must be a plain file name: {value!r}")
    if not cfg.install.profile_name.endswith(".sh"):
        raise ConfigError(f"{origin}: install.profile_name must end in .sh to be read at login")
    if "." in cfg.install.update_motd_name:
        raise ConfigError(f"{origin}: install.update_motd_name must not contain a dot; "
                          "pam skips such files")


def _check_install_path(value: str, where: str) -> None:
    if not value.startswith("/"):
        raise ConfigError(f"{where} must be an absolute path")
    if not plain_path(value):
        raise ConfigError(f"{where} may not contain spaces, quotes or '..': {value!r}")
    # /etc/linux-motd is fine, /etc is not: remove cleans up in here.
    if value in SHARED_DIRS or posixpath.dirname(value) == "/":
        raise ConfigError(f"{where} must not be a shared system directory: {value}")
    if any(value == root or value.startswith(root + "/") for root in UNSAFE_ROOTS):
        raise ConfigError(f"{where} must not be in a temporary or world-writable place: {value}")


CRON_LIMIT = (
    "cron cannot run at this refresh_interval. Use a number of minutes that divides an "
    "hour (5m, 10m, 15m, 20m, 30m), whole hours that divide a day (1h, 2h, 6h) or 1d."
)


def cron_schedule(seconds: int) -> Optional[str]:
    """The five time fields for an even interval, or None when cron has none."""
    minutes, rest = divmod(seconds, 60)
    if rest or minutes < 1:
        return None
    if minutes < 60 and 60 % minutes == 0:
        return f"*/{minutes} * * * *"
    hours, rest = divmod(minutes, 60)
    if rest or hours < 1 or 24 % hours:
        return None
    return "0 0 * * *" if hours == 24 else f"0 */{hours} * * *"


_USER_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_.-]*\$?")


@dataclass
class HostSettings:
    """What the inventory says about the banner of one host, checked."""

    hook: str
    fields: Dict[str, Any]
    thresholds: Dict[str, float]


def host_settings(host: Any, cfg: Config) -> HostSettings:
    """The `motd` block of an inventory host on top of the configuration."""
    origin = f"inventory, {host.name}"
    block = host.tool("motd") or {}
    unknown = set(block) - {"hook", "fields"}
    if unknown:
        raise ConfigError(
            f"{origin}: unknown key(s) in 'motd': "
            f"{', '.join(sorted(map(str, unknown)))}. Known: fields, hook"
        )
    hook = block.get("hook", cfg.install.hook)
    if hook not in _ENUMS[("install", "hook")]:
        raise ConfigError(f"{origin}: motd.hook must be one of auto, both, pam, profile")
    if host.become_user and not _USER_RE.fullmatch(host.become_user):
        raise ConfigError(f"{origin}: become_user is not a user name: {host.become_user!r}")

    own = block.get("fields") or {}
    if not isinstance(own, dict):
        raise ConfigError(f"{origin}: motd.fields must be a mapping")
    own = dict(own)
    thresholds = dict(cfg.thresholds)
    thresholds.update(check_thresholds(own.pop("thresholds", None) or {}, origin))
    toggles = dict(cfg.fields)
    toggles.update(check_fields(own, origin))
    return HostSettings(hook=hook, fields=toggles, thresholds=thresholds)

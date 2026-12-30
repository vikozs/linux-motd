"""Operator-side configuration.

Never contains passwords. Unknown keys are rejected rather than ignored, because
a misspelled safety setting that silently does nothing is worse than a crash.
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Mapping, Optional, Tuple

import yaml

from .errors import ConfigError

DURATION_RE = re.compile(r"^(\d+)\s*(s|m|h|d)$")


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
    prompt_pattern: str = r"\[sudo\] password"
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
    sentinel_begin: str = "# BEGIN linux-motd managed block"
    sentinel_end: str = "# END linux-motd managed block"
    adopt_unmanaged: bool = False
    required_phrases: List[str] = field(default_factory=list)
    escape_backslashes: bool = True
    manage_mode: bool = False
    manage_sshd_banner: bool = False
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
    width: int = 80
    utf8: str = "auto"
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
    "cache_stale_hours": 2,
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
    ("render", "utf8"): {"auto", "always", "never"},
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

    allowed_top = set(_SECTIONS) | {"version", "fields", "thresholds", "report"}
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
    for key, value in (raw.get("thresholds") or {}).items():
        if key not in DEFAULT_THRESHOLDS:
            raise ConfigError(
                f"{origin}: unknown threshold {key!r}. "
                f"Known: {', '.join(sorted(DEFAULT_THRESHOLDS))}"
            )
        if not isinstance(value, (int, float)) or isinstance(value, bool):
            raise ConfigError(f"{origin}: threshold {key} must be a number")
        cfg.thresholds[key] = float(value)

    _validate(cfg, origin)
    return cfg


def check_fields(block: Mapping[str, Any], origin: str) -> Dict[str, Any]:
    """Validate field toggles, from the config file or from one inventory host."""
    for key, value in block.items():
        if key not in DEFAULT_FIELDS:
            raise ConfigError(
                f"{origin}: unknown field toggle {key!r}. "
                f"Known: {', '.join(sorted(DEFAULT_FIELDS))}"
            )
        # A quoted "false" is a non-empty string, so it would switch the field on.
        if key != "extra_mounts" and value != "auto" and not isinstance(value, bool):
            raise ConfigError(f"{origin}: fields.{key} must be true, false or auto")
    return dict(block)


def _validate(cfg: Config, origin: str) -> None:
    if cfg.ssh.concurrency < 1:
        raise ConfigError(f"{origin}: ssh.concurrency must be at least 1")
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
    if cfg.render.width < 40:
        raise ConfigError(f"{origin}: render.width below 40 is not usable")
    for path in cfg.issue.paths:
        if not path.startswith("/"):
            raise ConfigError(f"{origin}: issue.paths entries must be absolute: {path}")
    if cfg.issue.sentinel_begin == cfg.issue.sentinel_end:
        raise ConfigError(f"{origin}: issue sentinels must differ")
    for attr in ("render_path", "refresh_path", "conf_dir", "cache_dir"):
        value = getattr(cfg.install, attr)
        if not value.startswith("/"):
            raise ConfigError(f"{origin}: install.{attr} must be an absolute path")

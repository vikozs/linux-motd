"""Build the change plan for one host. Read-only: nothing here writes.

The plan is what the operator approves. It must therefore be complete and
honest: every path that will be touched, what it looks like now, what it will
look like, and anything that makes the result different from what was asked for.
"""

from __future__ import annotations

import difflib
import hashlib
import posixpath
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from linux_fleet_common import ResolvedHost

from . import fields as field_registry
from . import issue as issue_mod
from .config import TOGGLED_FIELDS, Config, check_fields
from .detect import HostFacts, is_foreign_managed
from .errors import TemplateError
from .ssh_exec import Connection
from .template import Template, compile_shell, render_python, validate
from .version import CACHE_VERSION, __version__, build_stamp

try:
    from importlib.resources import files as _resource_files
except ImportError:  # pragma: no cover - Python 3.8 fallback
    _resource_files = None


ACTION_CREATE = "create"
ACTION_MODIFY = "modify"
ACTION_UNCHANGED = "unchanged"
ACTION_CHMOD = "chmod"
ACTION_REMOVE = "remove"


@dataclass
class PlannedFile:
    path: str
    action: str
    content: Optional[str] = None
    mode: int = 0o644
    owner: str = "root:root"
    current_sha: Optional[str] = None
    current_content: Optional[str] = None
    new_mode: Optional[str] = None
    note: str = ""

    @property
    def new_sha(self) -> Optional[str]:
        if self.content is None:
            return None
        return hashlib.sha256(self.content.encode("utf-8")).hexdigest()

    def diff(self, context: int = 3) -> str:
        if self.content is None:
            return ""
        before = (self.current_content or "").splitlines(keepends=True)
        after = self.content.splitlines(keepends=True)
        return "".join(
            difflib.unified_diff(
                before,
                after,
                fromfile=self.path,
                tofile=self.path,
                n=context,
            )
        )

    def size(self) -> int:
        return len(self.content.encode("utf-8")) if self.content else 0


@dataclass
class Plan:
    host: str
    facts: HostFacts
    hook: str
    files: List[PlannedFile] = field(default_factory=list)
    warnings: List[str] = field(default_factory=list)
    blockers: List[str] = field(default_factory=list)
    needs_adoption: List[str] = field(default_factory=list)
    distro_scripts_to_disable: Dict[str, str] = field(default_factory=dict)
    scheduler: str = "none"
    rendered_issue: Optional[str] = None

    @property
    def changed(self) -> bool:
        return any(f.action != ACTION_UNCHANGED for f in self.files)

    @property
    def touched_paths(self) -> List[str]:
        return [f.path for f in self.files]

    def summary(self) -> Dict[str, int]:
        counts: Dict[str, int] = {}
        for entry in self.files:
            counts[entry.action] = counts.get(entry.action, 0) + 1
        return counts


# ---------------------------------------------------------------------------
# Asset loading
# ---------------------------------------------------------------------------


def load_asset(name: str) -> str:
    if _resource_files is not None:
        return (_resource_files("linux_motd.assets") / name).read_text(encoding="utf-8")
    import os  # pragma: no cover

    here = os.path.join(os.path.dirname(__file__), "assets", name)
    with open(here, encoding="utf-8") as handle:  # pragma: no cover
        return handle.read()


def _substitute(text: str, mapping: Dict[str, str]) -> str:
    for key, value in mapping.items():
        text = text.replace(f"@{key}@", value)
    return text


# ---------------------------------------------------------------------------
# Script assembly
# ---------------------------------------------------------------------------


def meta_context(host: ResolvedHost, cfg: Config) -> Dict[str, str]:
    """Inventory vars, exposed to templates as meta.*"""
    context: Dict[str, str] = {}
    for key, value in host.vars.items():
        if isinstance(value, bool):
            context[key] = "1" if value else ""
        elif value is None:
            context[key] = ""
        else:
            context[key] = str(value)
    return context


def build_render_script(
    template: Template,
    host: ResolvedHost,
    cfg: Config,
    facts: HostFacts,
) -> str:
    """Prelude plus the compiled template body."""
    motd_cfg = host.tool("motd") or {}
    field_cfg = motd_cfg.get("fields") or {}

    extra_mounts = field_cfg.get("extra_mounts", cfg.fields.get("extra_mounts") or [])
    thresholds = dict(cfg.thresholds)
    thresholds.update(field_cfg.get("thresholds") or {})
    blanked = "\n".join(
        f"{field_registry.shell_var(name)}=''" for name in disabled_fields(host, cfg)
    )

    threshold_lines = "\n".join(
        f"LM_TH_{key}='{value}'" for key, value in sorted(thresholds.items())
    )

    meta = meta_context(host, cfg)
    meta_lines = "\n".join(
        f"LM_META_{key.upper()}='{_sq(value)}'" for key, value in sorted(meta.items())
    )

    prelude = _substitute(
        load_asset("render_prelude.sh"),
        {
            "VERSION": __version__,
            "BUILD_STAMP": build_stamp(),
            "TEMPLATE_ORIGIN": template.origin,
            "CACHE_DIR": cfg.install.cache_dir,
            "CACHE_VERSION": str(CACHE_VERSION),
            "STALE_AFTER": str(cfg.install.stale_after),
            "COLOR": cfg.render.color,
            "MARKERS": "1" if cfg.render.markers else "0",
            "WIDTH": str(cfg.render.width),
            "EXTRA_MOUNTS": " ".join(extra_mounts),
            "MAX_RENDER_MS": str(cfg.render.max_render_ms),
            "THRESHOLDS": threshold_lines,
            "META": meta_lines,
        },
    )
    return prelude + "\n" + blanked + "\n" + compile_shell(template)


def disabled_fields(host: ResolvedHost, cfg: Config) -> List[str]:
    """Template fields switched off by `fields`, with the host's own settings on top."""
    toggles = dict(cfg.fields)
    own = dict((host.tool("motd") or {}).get("fields") or {})
    own.pop("thresholds", None)
    toggles.update(check_fields(own, f"inventory, {host.name}"))
    return [
        name
        for toggle, names in TOGGLED_FIELDS.items()
        if toggles.get(toggle, True) is False
        for name in names
    ]


def _sq(value: str) -> str:
    return value.replace("'", "'\\''")


def resolve_hook(cfg: Config, host: ResolvedHost, facts: HostFacts) -> str:
    motd_cfg = host.tool("motd") or {}
    requested = motd_cfg.get("hook", cfg.install.hook)
    if requested != "auto":
        return requested
    return facts.recommended_hook()


def _static_target(cfg: Config, facts: HostFacts, hook: str) -> Optional[str]:
    """Where the refresh timer writes rendered output, in pam-ish hook modes."""
    if hook not in ("pam", "both"):
        return None
    if facts.update_motd_dir:
        return None  # Debian executes the hook directly, nothing static needed
    if facts.pam_motd_dir:
        return posixpath.join("/etc/motd.d", cfg.install.motd_d_name)
    return "/etc/motd"


# ---------------------------------------------------------------------------
# Plan construction
# ---------------------------------------------------------------------------


def build_plan(
    conn: Connection,
    host: ResolvedHost,
    cfg: Config,
    facts: HostFacts,
    motd_template: Template,
    issue_template: Optional[Template] = None,
    *,
    adopt: bool = False,
) -> Plan:
    hook = resolve_hook(cfg, host, facts)
    plan = Plan(host=host.name, facts=facts, hook=hook)
    plan.warnings.extend(facts.warnings)

    if not facts.supports(hook):
        plan.blockers.append(
            f"hook {hook!r} is not supported on {facts.pretty or facts.family}; "
            f"this host supports {facts.recommended_hook()!r}"
        )
        return plan

    meta = meta_context(host, cfg)
    validate(motd_template, meta_ok=list(meta))

    # -- renderer ----------------------------------------------------------
    render_body = build_render_script(motd_template, host, cfg, facts)
    _add(plan, conn, cfg.install.render_path, render_body, mode=0o755)

    # -- hooks -------------------------------------------------------------
    if hook in ("profile", "both"):
        profile_path = posixpath.join("/etc/profile.d", cfg.install.profile_name)
        body = _substitute(
            load_asset("profile_hook.sh"),
            {
                "VERSION": __version__,
                "BUILD_STAMP": build_stamp(),
                "RENDER_PATH": cfg.install.render_path,
            },
        )
        _add(plan, conn, profile_path, body, mode=0o644)

    static_target = _static_target(cfg, facts, hook)

    if hook in ("pam", "both"):
        if facts.update_motd_dir:
            hook_path = posixpath.join(
                "/etc/update-motd.d", cfg.install.update_motd_name
            )
            body = _substitute(
                load_asset("update_motd_hook.sh"),
                {
                    "VERSION": __version__,
                    "BUILD_STAMP": build_stamp(),
                    "RENDER_PATH": cfg.install.render_path,
                },
            )
            _add(plan, conn, hook_path, body, mode=0o755)
        elif static_target:
            # RHEL 8/9 motd.d drop-ins are static: pam reads them, it does not
            # execute them. The refresh timer is what keeps this file current.
            _add(
                plan,
                conn,
                static_target,
                "",
                mode=0o644,
                note="written by the refresh timer; pam reads it as static text",
                generated=_refresh_writes(conn, cfg, static_target),
            )

    _drop_other_hooks(plan, conn, cfg)

    # -- slow path ---------------------------------------------------------
    refresh_body = _substitute(
        load_asset("refresh.sh"),
        {
            "VERSION": __version__,
            "BUILD_STAMP": build_stamp(),
            "CACHE_DIR": cfg.install.cache_dir,
            "CACHE_VERSION": str(CACHE_VERSION),
            "RENDER_PATH": cfg.install.render_path,
            "STATIC_TARGET": static_target or "",
            "AUDIT_RESULT": "/var/lib/linux-audit/last-run.json",
            "HARDEN_RESULT": "/var/lib/linux-harden/last-run.json",
        },
    )
    _add(plan, conn, cfg.install.refresh_path, refresh_body, mode=0o755)

    scheduler = cfg.install.scheduler
    if scheduler == "auto":
        scheduler = "systemd" if facts.has_systemd_timers else "cron"
    plan.scheduler = scheduler

    if scheduler == "systemd":
        service = _substitute(
            load_asset("linux-motd-refresh.service"),
            {"REFRESH_PATH": cfg.install.refresh_path},
        )
        timer = _substitute(
            load_asset("linux-motd-refresh.timer"),
            {
                "INTERVAL": f"{cfg.install.refresh_interval}s",
                "SPLAY": f"{cfg.install.refresh_splay}s",
            },
        )
        _add(plan, conn, "/etc/systemd/system/linux-motd-refresh.service", service)
        _add(plan, conn, "/etc/systemd/system/linux-motd-refresh.timer", timer)
    else:
        minutes = max(1, cfg.install.refresh_interval // 60)
        cron = (
            f"# linux-motd {__version__} build {build_stamp()}\n"
            f"# Randomised sleep replaces the systemd timer's RandomizedDelaySec.\n"
            f"*/{minutes} * * * * root sleep $((RANDOM \\% {cfg.install.refresh_splay})); "
            f"{cfg.install.refresh_path} >/dev/null 2>&1\n"
        )
        _add(plan, conn, "/etc/cron.d/linux-motd", cron, mode=0o644)

    # -- distro scripts ----------------------------------------------------
    # chmod -x, mode recorded, restored on remove. Moving them aside loses to an
    # apt upgrade that recreates the original and leaves a stale copy behind.
    if cfg.safety.disable_distro_motd_scripts and facts.distro_motd_scripts:
        for path, mode in facts.distro_motd_scripts.items():
            if mode and mode.endswith(("1", "3", "5", "7")):
                plan.distro_scripts_to_disable[path] = mode
                plan.files.append(
                    PlannedFile(
                        path=path,
                        action=ACTION_CHMOD,
                        new_mode="644",
                        note=f"disable distro script (was {mode}, restored on remove)",
                    )
                )

    # -- issue banner ------------------------------------------------------
    if cfg.issue.enabled and issue_template is not None:
        _plan_issue(plan, conn, cfg, facts, issue_template, meta, adopt=adopt)

    # -- safety checks -----------------------------------------------------
    _check_foreign(plan, cfg, facts)
    _check_space(plan, cfg, facts)
    _check_mode_drift(plan, cfg, facts)

    return plan


def _plan_issue(
    plan: Plan,
    conn: Connection,
    cfg: Config,
    facts: HostFacts,
    template: Template,
    meta: Dict[str, str],
    *,
    adopt: bool,
) -> None:
    validate(template, meta_ok=list(meta), issue_mode=True)

    context: Dict[str, Any] = {f"meta.{k}": v for k, v in meta.items()}
    rendered = render_python(template, context)
    if cfg.issue.escape_backslashes:
        rendered = issue_mod.escape_backslashes(rendered)

    missing = issue_mod.missing_phrases(rendered, cfg.issue.required_phrases)
    if missing:
        raise TemplateError(
            "required phrase(s) missing from the rendered pre-auth banner: "
            + ", ".join(repr(m) for m in missing)
        )
    plan.rendered_issue = rendered

    for path in cfg.issue.paths:
        existing = conn.read_file(path)
        content, needs_adoption = issue_mod.compose(
            existing,
            rendered,
            begin=cfg.issue.sentinel_begin,
            end=cfg.issue.sentinel_end,
            adopt=adopt,
        )
        if needs_adoption:
            plan.needs_adoption.append(path)
            plan.warnings.append(
                f"{path} has hand-written content and no linux-motd sentinels. "
                "It will not be modified without --adopt."
            )
            continue
        _add(plan, conn, path, content, mode=0o644, existing=existing)

    if cfg.issue.report_effective_banner:
        target = "/etc/issue.net"
        if target in cfg.issue.paths and not issue_mod.banner_effective(
            facts.sshd_banner, target
        ):
            where = facts.sshd_banner_file or "no sshd_config file"
            plan.warnings.append(
                f"{target} will be written but sshd will not display it: "
                f"Banner is {facts.sshd_banner or 'unset'} ({where}). "
                "linux-harden owns that directive."
            )


def _refresh_writes(conn: Connection, cfg: Config, target: str) -> bool:
    """True when the refresh script already on the host owns this file."""
    script = conn.read_file(cfg.install.refresh_path) or ""
    return f"STATIC_TARGET='{target}'" in script.splitlines()


def _drop_other_hooks(plan: Plan, conn: Connection, cfg: Config) -> None:
    """Remove our banner files of another hook mode, or the banner shows twice."""
    planned = set(plan.touched_paths)
    for path in (
        posixpath.join("/etc/profile.d", cfg.install.profile_name),
        posixpath.join("/etc/motd.d", cfg.install.motd_d_name),
        posixpath.join("/etc/update-motd.d", cfg.install.update_motd_name),
    ):
        if path in planned:
            continue
        existing = conn.read_file(path)
        if existing is not None:
            plan.files.append(
                PlannedFile(
                    path=path,
                    action=ACTION_REMOVE,
                    current_content=existing,
                    note=f"left over from another hook mode, not used by {plan.hook!r}",
                )
            )


def _add(
    plan: Plan,
    conn: Connection,
    path: str,
    content: str,
    *,
    mode: int = 0o644,
    owner: str = "root:root",
    note: str = "",
    existing: Optional[str] = None,
    generated: bool = False,
) -> None:
    """generated: the host rewrites this file itself, so its content is not drift."""
    if existing is None:
        existing = conn.read_file(path)
    current_sha = (
        hashlib.sha256(existing.encode("utf-8")).hexdigest()
        if existing is not None
        else None
    )
    new_sha = hashlib.sha256(content.encode("utf-8")).hexdigest()

    if existing is None:
        action = ACTION_CREATE
    elif generated or current_sha == new_sha:
        action = ACTION_UNCHANGED
    else:
        action = ACTION_MODIFY

    plan.files.append(
        PlannedFile(
            path=path,
            action=action,
            content=content,
            mode=mode,
            owner=owner,
            current_sha=current_sha,
            current_content=existing,
            note=note,
        )
    )


def _check_foreign(plan: Plan, cfg: Config, facts: HostFacts) -> None:
    if not cfg.safety.refuse_if_foreign_managed:
        return
    for planned in plan.files:
        marker = is_foreign_managed(facts, planned.path)
        if marker and planned.action != ACTION_UNCHANGED:
            plan.blockers.append(
                f"{planned.path} appears to be managed by {marker}. "
                "Overwriting it would fight another tool. Resolve ownership, or set "
                "safety.refuse_if_foreign_managed: false to proceed anyway."
            )


def _check_space(plan: Plan, cfg: Config, facts: HostFacts) -> None:
    if facts.free_kb_var and facts.free_kb_var < cfg.safety.require_free_kb:
        plan.blockers.append(
            f"only {facts.free_kb_var} KB free in /var, "
            f"{cfg.safety.require_free_kb} KB required for backups"
        )


def _check_mode_drift(plan: Plan, cfg: Config, facts: HostFacts) -> None:
    """Warn when a distro script we previously disabled is executable again.

    An apt upgrade that rewrites the script resets the executable bit, which
    silently restores a doubled banner. Only meaningful on a host that already
    has linux-motd installed; a first install has nothing to drift from.
    """
    if not cfg.safety.warn_on_mode_drift:
        return
    already_installed = any(
        f.path == cfg.install.render_path and f.action != ACTION_CREATE
        for f in plan.files
    )
    if not already_installed:
        return
    for path in plan.distro_scripts_to_disable:
        plan.warnings.append(
            f"{path} is executable again; a package upgrade reset the mode and the "
            "banner would be doubled until this push re-disables it"
        )


def unknown_fields_hint() -> List[str]:
    return sorted(field_registry.REGISTRY)

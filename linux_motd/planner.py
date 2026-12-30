"""Build the change plan for one host. Read-only: nothing here writes.

The plan is what the operator approves. It must therefore be complete and
honest: every path that will be touched, what it looks like now, what it will
look like, and anything that makes the result different from what was asked for.
"""

from __future__ import annotations

import difflib
import hashlib
import posixpath
import re
from dataclasses import dataclass, field
from typing import Any, Collection, Dict, List, Optional

from linux_fleet_common import ResolvedHost

from . import backup as backup_mod
from . import fields as field_registry
from . import issue as issue_mod
from .config import CRON_LIMIT, TOGGLED_FIELDS, Config, cron_schedule, host_settings
from .detect import HostFacts, is_foreign_managed
from .errors import TemplateError
from .ssh_exec import Connection, encode
from .template import Template, compile_shell, render_python, validate
from .version import CACHE_VERSION, __version__, build_stamp

try:
    from importlib.resources import files as _resource_files
except ImportError:  # pragma: no cover - Python 3.8 fallback
    _resource_files = None


TIMER_PATH = "/etc/systemd/system/linux-motd-refresh.timer"
SERVICE_PATH = "/etc/systemd/system/linux-motd-refresh.service"
CRON_PATH = "/etc/cron.d/linux-motd"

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
        return hashlib.sha256(encode(self.content)).hexdigest()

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
        return len(encode(self.content)) if self.content else 0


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
    timer_off: bool = False  # the unit files may be right and the timer still stopped

    @property
    def changed(self) -> bool:
        return self.timer_off or any(f.action != ACTION_UNCHANGED for f in self.files)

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
    # One pass, so that a value containing @META@ is left alone.
    return re.sub(r"@([A-Z_]+)@", lambda m: mapping.get(m.group(1), m.group(0)), text)


# ---------------------------------------------------------------------------
# Script assembly
# ---------------------------------------------------------------------------


def meta_context(host: ResolvedHost, cfg: Config) -> Dict[str, str]:
    """Inventory vars, exposed to templates as meta.*"""
    context: Dict[str, str] = {}
    for key, value in host.vars.items():
        key = str(key)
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
    settings = host_settings(host, cfg)
    blanked = "\n".join(
        f"{field_registry.shell_var(name)}=''" for name in disabled_fields(host, cfg)
    )

    threshold_lines = "\n".join(
        f"LM_TH_{key}='{value}'" for key, value in sorted(settings.thresholds.items())
    )

    # Every local user can read the script, and the inventory is shared with other
    # tools, so only what the template shows goes in.
    meta = meta_context(host, cfg)
    used = [n for n in template.referenced() if n.startswith("meta.") and n[5:] in meta]
    meta_lines = "\n".join(
        f"{field_registry.shell_var(name)}='{_sq(meta[name[5:]])}'" for name in sorted(used)
    )

    prelude = _substitute(
        load_asset("render_prelude.sh"),
        {
            "VERSION": __version__,
            "BUILD_STAMP": build_stamp(),
            # A file name lands in a comment; a line break would end the comment.
            "TEMPLATE_ORIGIN": re.sub(
                r"[^\w. -]", "?", re.split(r"[/\\]", template.origin)[-1]),
            "CACHE_DIR": cfg.install.cache_dir,
            "CACHE_VERSION": str(CACHE_VERSION),
            "STALE_AFTER": str(cfg.install.stale_after),
            "COLOR": cfg.render.color,
            "MARKERS": "1" if cfg.render.markers else "0",
            "EXTRA_MOUNTS": " ".join(settings.fields.get("extra_mounts") or []),
            "MAX_RENDER_MS": str(cfg.render.max_render_ms),
            "THRESHOLDS": threshold_lines,
            "META": meta_lines,
        },
    )
    return prelude + "\n" + blanked + "\n" + compile_shell(template)


def disabled_fields(host: ResolvedHost, cfg: Config) -> List[str]:
    """Template fields switched off by `fields`, with the host's own settings on top."""
    toggles = host_settings(host, cfg).fields
    return [
        name
        for toggle, names in TOGGLED_FIELDS.items()
        if toggles.get(toggle, True) is False
        for name in names
    ]


def _sq(value: str) -> str:
    return value.replace("'", "'\\''")


def resolve_hook(cfg: Config, host: ResolvedHost, facts: HostFacts) -> str:
    requested = host_settings(host, cfg).hook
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


def check_host(
    host: ResolvedHost,
    cfg: Config,
    motd_template: Optional[Template],
    issue_template: Optional[Template] = None,
) -> None:
    """Everything about a host that can be wrong before anyone connects to it."""
    host_settings(host, cfg)
    meta = meta_context(host, cfg)
    try:
        if motd_template is not None:
            validate(motd_template, meta_ok=list(meta))
        if issue_template is not None:
            render_issue(cfg, issue_template, meta)
    except TemplateError as exc:
        raise TemplateError(f"{host.name}: {exc}") from exc


def render_issue(cfg: Config, template: Template, meta: Dict[str, str]) -> str:
    """The text of the pre-auth banner, as a visitor should see it."""
    validate(template, meta_ok=list(meta), issue_mode=True)
    context: Dict[str, Any] = {f"meta.{k}": v for k, v in meta.items()}
    rendered = render_python(template, context)
    missing = issue_mod.missing_phrases(rendered, cfg.issue.required_phrases)
    if missing:
        raise TemplateError(
            "required phrase(s) missing from the rendered pre-auth banner: "
            + ", ".join(repr(m) for m in missing)
        )
    return rendered


def build_plan(
    conn: Connection,
    host: ResolvedHost,
    cfg: Config,
    facts: HostFacts,
    motd_template: Template,
    issue_template: Optional[Template] = None,
    *,
    adopt: Collection[str] = (),
) -> Plan:
    """adopt: issue files with hand-written content that may be changed."""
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
    if static_target != "/etc/motd" and _refresh_writes(conn, cfg, "/etc/motd"):
        _give_back_motd(plan, conn, cfg)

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
            "EXTRA_MOUNTS": " ".join(host_settings(host, cfg).fields.get("extra_mounts") or []),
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
        _add(plan, conn, SERVICE_PATH, service)
        _add(plan, conn, TIMER_PATH, timer)
        state = conn.sudo("systemctl is-active linux-motd-refresh.timer").stdout.strip()
        plan.timer_off = state != "active"
    else:
        schedule = cron_schedule(cfg.install.refresh_interval)
        if schedule is None:
            plan.blockers.append(CRON_LIMIT)
            return plan
        _add(plan, conn, CRON_PATH, _cron_file(host, cfg, schedule), mode=0o644)

    _drop(plan, conn, [CRON_PATH] if scheduler == "systemd" else [TIMER_PATH, SERVICE_PATH],
          f"left over from another scheduler, this host uses {scheduler}")

    # -- distro scripts ----------------------------------------------------
    # chmod -x, mode recorded, restored on remove. Moving them aside loses to an
    # apt upgrade that recreates the original and leaves a stale copy behind.
    if cfg.safety.disable_distro_motd_scripts and facts.distro_motd_scripts:
        own = posixpath.join("/etc/update-motd.d", cfg.install.update_motd_name)
        for path, mode in facts.distro_motd_scripts.items():
            # Any execute bit: pam runs these as root, so the owner's is enough.
            if path != own and mode and int(mode, 8) & 0o111:
                plan.distro_scripts_to_disable[path] = mode
                plan.files.append(
                    PlannedFile(
                        path=path,
                        action=ACTION_CHMOD,
                        new_mode=oct(int(mode, 8) & ~0o111)[2:],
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
    adopt: Collection[str],
) -> None:
    rendered = render_issue(cfg, template, meta)
    plan.rendered_issue = rendered

    for path in cfg.issue.paths:
        existing = conn.read_file(path)
        # Only getty expands backslashes; sshd would show the doubled ones.
        escape = cfg.issue.escape_backslashes and issue_mod.read_by_getty(path)
        content, needs_adoption = issue_mod.compose(
            existing,
            issue_mod.escape_backslashes(rendered) if escape else rendered,
            begin=cfg.issue.sentinel_begin,
            end=cfg.issue.sentinel_end,
            adopt=path in adopt,
        )
        if needs_adoption:
            plan.needs_adoption.append(path)
            plan.warnings.append(
                f"{path} has hand-written content and no linux-motd sentinels. "
                "It will not be modified without --adopt."
            )
            continue
        mode, owner = 0o644, "root:root"
        info = None if cfg.issue.manage_mode or existing is None else conn.stat_file(path)
        if info:
            # linux-harden owns these two unless manage_mode says otherwise.
            mode = int(info.get("mode") or "644", 8)
            owner = info.get("owner") or owner
        _add(plan, conn, path, content, mode=mode, owner=owner, existing=existing, info=info)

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


def _cron_file(host: ResolvedHost, cfg: Config, schedule: str) -> str:
    # A fixed delay per host spreads the fleet out. Cron runs /bin/sh, which has no
    # $RANDOM on Debian, and its short PATH hides ip and restorecon.
    delay = 0
    if cfg.install.refresh_splay:
        digest = hashlib.sha256(host.name.encode("utf-8")).hexdigest()
        delay = int(digest[:8], 16) % cfg.install.refresh_splay
    wait = f"sleep {delay}; " if delay else ""
    return (
        f"# linux-motd {__version__} build {build_stamp()}\n"
        "PATH=/usr/sbin:/usr/bin:/sbin:/bin\n"
        "# The delay is different on every host, like the timer's RandomizedDelaySec.\n"
        f"{schedule} root {wait}{cfg.install.refresh_path} >/dev/null 2>&1\n"
    )


def _drop_other_hooks(plan: Plan, conn: Connection, cfg: Config) -> None:
    """Remove our banner files of another hook mode, or the banner shows twice."""
    _drop(
        plan,
        conn,
        [
            posixpath.join("/etc/profile.d", cfg.install.profile_name),
            posixpath.join("/etc/motd.d", cfg.install.motd_d_name),
            posixpath.join("/etc/update-motd.d", cfg.install.update_motd_name),
        ],
        f"left over from another hook mode, not used by {plan.hook!r}",
    )


def _drop(plan: Plan, conn: Connection, paths: List[str], note: str) -> None:
    planned = set(plan.touched_paths)
    for path in paths:
        if path in planned:
            continue
        existing = conn.read_file(path)
        if existing is not None:
            plan.files.append(
                PlannedFile(path=path, action=ACTION_REMOVE, current_content=existing, note=note)
            )


def _give_back_motd(plan: Plan, conn: Connection, cfg: Config) -> None:
    """The timer no longer writes /etc/motd, so the last banner would stay in it."""
    before = backup_mod.baseline(conn, cfg.safety.backup_dir)
    entry = next((f for f in before.files if f.path == "/etc/motd"), None) if before else None
    if entry is None or conn.read_file("/etc/motd") is None:
        return
    if not entry.existed:
        _drop(plan, conn, ["/etc/motd"], "holds the banner of another hook mode")
        return
    original = conn.read_file(posixpath.join(cfg.safety.backup_dir, entry.backup or ""))
    if original is not None:
        _add(plan, conn, "/etc/motd", original, mode=int(entry.mode or "644", 8),
             owner=entry.owner or "root:root", note="the content from before linux-motd")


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
    info: Optional[Dict[str, str]] = None,
) -> None:
    """generated: the host rewrites this file itself, so its content is not drift."""
    if existing is None:
        existing = conn.read_file(path)
    current_sha = (
        hashlib.sha256(encode(existing)).hexdigest()
        if existing is not None
        else None
    )
    new_sha = hashlib.sha256(encode(content)).hexdigest()

    if existing is None:
        action = ACTION_CREATE
    elif generated:
        action = ACTION_UNCHANGED
    elif current_sha == new_sha:
        action = ACTION_UNCHANGED
        # The right content does nothing without the right mode.
        info = info or conn.stat_file(path) or {}
        wrong = [
            f"{what} is {found}, should be {wanted}"
            for what, found, wanted in (
                ("mode", info.get("mode"), oct(mode)[2:]), ("owner", info.get("owner"), owner))
            if found and found != wanted
        ]
        if wrong:
            action = ACTION_MODIFY
            note = "; ".join(wrong)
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
    if facts.free_kb_var is not None and facts.free_kb_var < cfg.safety.require_free_kb:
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

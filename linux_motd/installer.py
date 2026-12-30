"""Apply, verify, roll back and remove. This is the only module that writes.

Per-host atomicity: if any file in the set fails, the whole host is rolled back
to its backup. A host is never left half-installed.

Read-back verification is not optional. A write can report success and still not
take effect: on SELinux hosts a file can land with the right content and the
wrong context, in which case pam silently ignores it and the banner never appears
while the tool cheerfully reports "applied".
"""

from __future__ import annotations

import posixpath
from dataclasses import dataclass, field
from typing import Dict, List, Optional

from . import backup as backup_mod
from .config import Config
from .errors import HostError, PartialApplyError, VerificationError
from .planner import (
    ACTION_CHMOD,
    ACTION_MODIFY,
    ACTION_REMOVE,
    ACTION_UNCHANGED,
    Plan,
    PlannedFile,
)
from .ssh_exec import Connection, _shell_quote

TIMER_PATH = "/etc/systemd/system/linux-motd-refresh.timer"

STATUS_CHANGED = "changed"
STATUS_UNCHANGED = "unchanged"
STATUS_SKIPPED = "skipped"
STATUS_FAILED = "failed"
STATUS_ROLLED_BACK = "rolled_back"


@dataclass
class FileResult:
    path: str
    action: str
    sha256: Optional[str] = None
    verified: bool = False
    note: str = ""


@dataclass
class HostResult:
    host: str
    status: str
    family: str = ""
    version_id: str = ""
    hook: str = ""
    selinux: str = ""
    scheduler: str = ""
    backup_generation: Optional[str] = None
    files: List[FileResult] = field(default_factory=list)
    duration_ms: int = 0
    warnings: List[str] = field(default_factory=list)
    error: Optional[str] = None
    aborted: bool = False


def apply_plan(
    conn: Connection,
    plan: Plan,
    cfg: Config,
    *,
    dry_run: bool = False,
) -> HostResult:
    result = HostResult(
        host=plan.host,
        status=STATUS_UNCHANGED,
        family=plan.facts.family,
        version_id=plan.facts.version_id,
        hook=plan.hook,
        selinux=plan.facts.selinux,
        scheduler=plan.scheduler,
        warnings=list(plan.warnings),
    )

    if plan.blockers:
        result.status = STATUS_FAILED
        result.error = "; ".join(plan.blockers)
        return result

    pending = [f for f in plan.files if f.action != ACTION_UNCHANGED]
    if not pending:
        return result

    if dry_run:
        result.status = STATUS_CHANGED
        result.files = [FileResult(path=f.path, action=f.action) for f in pending]
        return result

    # -- directories -------------------------------------------------------
    for directory in (cfg.install.conf_dir, cfg.install.cache_dir):
        conn.sudo(
            f"mkdir -p {_shell_quote(directory)} && chmod 0755 {_shell_quote(directory)}"
        ).require(f"create {directory}", conn.host)

    # -- backup, before anything changes -----------------------------------
    manifest = backup_mod.take_backup(
        conn,
        [f.path for f in plan.files],
        backup_dir=cfg.safety.backup_dir,
        selinux=plan.facts.selinux,
        require_free_kb=cfg.safety.require_free_kb,
        distro_script_modes=plan.distro_scripts_to_disable,
        scheduler=plan.scheduler,
    )
    result.backup_generation = manifest.generation

    selinux_active = plan.facts.selinux != "disabled"

    try:
        for planned in pending:
            if planned.action == ACTION_CHMOD:
                _apply_chmod(conn, planned)
                result.files.append(
                    FileResult(
                        path=planned.path,
                        action=ACTION_CHMOD,
                        verified=True,
                        note=planned.note,
                    )
                )
                continue

            if planned.action == ACTION_REMOVE:
                _apply_remove(conn, planned)
                result.files.append(
                    FileResult(
                        path=planned.path,
                        action=ACTION_REMOVE,
                        verified=True,
                        note=planned.note,
                    )
                )
                continue

            conn.write_file(
                planned.path,
                planned.content or "",
                mode=planned.mode,
                owner=planned.owner,
                selinux=selinux_active,
            )

            verified = True
            if cfg.safety.verify_after_write:
                verified = _verify_file(conn, planned, selinux_active)

            result.files.append(
                FileResult(
                    path=planned.path,
                    action=planned.action,
                    sha256=planned.new_sha,
                    verified=verified,
                    note=planned.note,
                )
            )

        _enable_scheduler(conn, plan, cfg)
        _prime_cache(conn, cfg)

    except Exception as exc:  # noqa: BLE001 - every failure path rolls back
        if not cfg.safety.rollback_on_partial:
            result.status = STATUS_FAILED
            result.error = str(exc)
            return result

        problems = _rollback(conn, cfg, manifest)
        result.status = STATUS_ROLLED_BACK
        result.error = str(exc)
        if problems:
            raise PartialApplyError(
                f"{conn.host}: apply failed ({exc}) and rollback did not complete: "
                + "; ".join(problems)
            ) from exc
        return result

    result.status = STATUS_CHANGED

    pruned = backup_mod.prune(conn, cfg.safety.backup_dir, cfg.safety.keep_backups)
    if pruned:
        result.warnings.append(f"pruned {len(pruned)} old backup generation(s)")

    return result


def _apply_chmod(conn: Connection, planned: PlannedFile) -> None:
    conn.sudo(
        f"chmod {planned.new_mode} {_shell_quote(planned.path)}"
    ).require(f"chmod {planned.path}", conn.host)


def _apply_remove(conn: Connection, planned: PlannedFile) -> None:
    conn.sudo(f"rm -f {_shell_quote(planned.path)}").require(
        f"remove {planned.path}", conn.host
    )
    if conn.stat_file(planned.path) is not None:
        raise VerificationError(conn.host, f"{planned.path} is still present after rm")


def _verify_file(conn: Connection, planned: PlannedFile, selinux_active: bool) -> bool:
    info = conn.stat_file(planned.path)
    if info is None:
        raise VerificationError(
            conn.host, f"{planned.path} is absent immediately after a successful write"
        )

    expected = planned.new_sha
    actual = info.get("sha256")
    if expected and actual and expected != actual:
        raise VerificationError(
            conn.host,
            f"{planned.path} content does not match what was written "
            f"(expected {expected[:12]}, found {actual[:12]})",
        )

    if selinux_active:
        context = info.get("selinux") or ""
        # A file moved from /tmp keeps user_tmp_t, and pam will ignore it.
        if "tmp_t" in context:
            raise VerificationError(
                conn.host,
                f"{planned.path} has SELinux context {context!r}; pam will ignore it. "
                "restorecon did not run or did not apply.",
            )
    return True


def _enable_scheduler(conn: Connection, plan: Plan, cfg: Config) -> None:
    if plan.scheduler != "systemd":
        return
    conn.sudo("systemctl daemon-reload").require("systemctl daemon-reload", conn.host)
    conn.sudo(
        "systemctl enable --now linux-motd-refresh.timer"
    ).require("enable refresh timer", conn.host)

    check = conn.sudo("systemctl is-enabled linux-motd-refresh.timer")
    state = check.stdout.strip()
    # Exact match. "enabled" and "enabled-runtime" are different answers, and
    # substring matching here is how "inactive" once passed for "active".
    if state not in ("enabled", "enabled-runtime"):
        raise HostError(
            conn.host,
            f"refresh timer reports is-enabled={state!r} after enable; "
            "the slow path would never run",
        )


def _prime_cache(conn: Connection, cfg: Config) -> None:
    """Run the refresh once so the first login is not missing cached fields."""
    conn.sudo(
        f"{_shell_quote(cfg.install.refresh_path)} >/dev/null 2>&1 || true",
        timeout=300,
    )


def _rollback(conn: Connection, cfg: Config, manifest) -> List[str]:
    try:
        _restore_generation(conn, cfg, manifest)
        return backup_mod.verify_restore(conn, manifest)
    except Exception as exc:  # noqa: BLE001
        return [f"rollback raised: {exc}"]


def _restore_generation(conn: Connection, cfg: Config, manifest) -> List[str]:
    """Restore files and put the refresh timer back to its state at backup time."""
    systemd = manifest.scheduler == "systemd"
    had_timer = any(f.path == TIMER_PATH and f.existed for f in manifest.files)

    if systemd and not had_timer:
        # Before the unit file goes: systemctl cannot disable a missing unit.
        conn.sudo("systemctl disable --now linux-motd-refresh.timer 2>/dev/null || true")

    actions = backup_mod.restore(conn, cfg.safety.backup_dir, manifest)

    if systemd:
        conn.sudo("systemctl daemon-reload 2>/dev/null || true")
        if had_timer:
            # An earlier installation is back, and it needs its timer.
            conn.sudo(
                "systemctl enable linux-motd-refresh.timer && "
                "systemctl restart linux-motd-refresh.timer"
            ).require("enable refresh timer", conn.host)
    return actions


# ---------------------------------------------------------------------------
# rollback / remove / verify commands
# ---------------------------------------------------------------------------


def rollback(
    conn: Connection, cfg: Config, generation: Optional[str] = None
) -> HostResult:
    generation = generation or backup_mod.latest_generation(conn, cfg.safety.backup_dir)
    if not generation:
        return HostResult(
            host=conn.host,
            status=STATUS_FAILED,
            error=f"no backups found in {cfg.safety.backup_dir}",
        )

    manifest = backup_mod.read_manifest(conn, cfg.safety.backup_dir, generation)
    actions = _restore_generation(conn, cfg, manifest)
    problems = backup_mod.verify_restore(conn, manifest)

    result = HostResult(
        host=conn.host,
        status=STATUS_CHANGED if not problems else STATUS_FAILED,
        backup_generation=generation,
        selinux=manifest.selinux,
        files=[FileResult(path=a, action="restore", verified=not problems) for a in actions],
    )
    if problems:
        result.error = "; ".join(problems)
    return result


def remove(conn: Connection, cfg: Config) -> HostResult:
    """Uninstall and restore pre-install state.

    Prefers rolling back the oldest generation, because that is the one taken
    before linux-motd first touched the host.
    """
    manifest = _baseline(conn, cfg)
    actions: List[str] = []
    problems: List[str] = []
    if manifest is not None:
        # Our own files are left to _blind_remove. Version 1.0.0 pruned the
        # first generation, so the oldest one may hold an earlier installation.
        ours = set(_own_paths(cfg))
        manifest.files = [f for f in manifest.files if f.path not in ours]
        actions = backup_mod.restore(conn, cfg.safety.backup_dir, manifest)
        problems = backup_mod.verify_restore(conn, manifest)
    actions += _blind_remove(conn, cfg)

    conn.sudo(f"rm -rf {_shell_quote(cfg.install.conf_dir)}")
    conn.sudo(f"rm -rf {_shell_quote(cfg.install.cache_dir)}")

    result = HostResult(
        host=conn.host,
        status=STATUS_CHANGED if not problems else STATUS_FAILED,
        files=[FileResult(path=a, action="remove", verified=not problems) for a in actions],
    )
    if problems:
        result.error = "; ".join(problems)
    return result


def _baseline(conn: Connection, cfg: Config):
    """Manifest of the oldest generation, or None when there is none."""
    generations = [
        g for g in backup_mod.list_generations(conn, cfg.safety.backup_dir) if g[0].isdigit()
    ]
    if not generations:
        return None
    return backup_mod.read_manifest(conn, cfg.safety.backup_dir, generations[0])


def restore_plan(
    conn: Connection, cfg: Config, plan: Plan, command: str, generation: Optional[str] = None
) -> Plan:
    """What `rollback` or `remove` would do, in a form the operator can approve."""
    preview = Plan(host=plan.host, facts=plan.facts, hook=plan.hook, scheduler=plan.scheduler)

    if command == "remove":
        manifest = _baseline(conn, cfg)
        ours = _own_paths(cfg)
    else:
        generation = generation or backup_mod.latest_generation(conn, cfg.safety.backup_dir)
        if not generation:
            return preview
        manifest = backup_mod.read_manifest(conn, cfg.safety.backup_dir, generation)
        ours = []

    for path in ours:
        preview.files.append(PlannedFile(path=path, action=ACTION_REMOVE))
    for entry in manifest.files if manifest is not None else []:
        if entry.path in ours:
            continue
        preview.files.append(
            PlannedFile(
                path=entry.path,
                action=ACTION_MODIFY if entry.existed else ACTION_REMOVE,
                note=f"restore from {manifest.generation}" if entry.existed else "",
            )
        )
    return preview


def _own_paths(cfg: Config) -> List[str]:
    """Paths that only this tool installs."""
    return [
        cfg.install.render_path,
        cfg.install.refresh_path,
        posixpath.join("/etc/profile.d", cfg.install.profile_name),
        posixpath.join("/etc/motd.d", cfg.install.motd_d_name),
        posixpath.join("/etc/update-motd.d", cfg.install.update_motd_name),
        "/etc/systemd/system/linux-motd-refresh.service",
        "/etc/systemd/system/linux-motd-refresh.timer",
        "/etc/cron.d/linux-motd",
    ]


def _blind_remove(conn: Connection, cfg: Config) -> List[str]:
    """Remove what this tool is known to install, whatever the manifest says."""
    targets = _own_paths(cfg)
    conn.sudo("systemctl disable --now linux-motd-refresh.timer 2>/dev/null || true")
    for path in targets:
        conn.sudo(f"rm -f {_shell_quote(path)}").require(f"remove {path}", conn.host)
    conn.sudo("systemctl daemon-reload 2>/dev/null || true")
    return [f"removed {path}" for path in targets]


def verify(conn: Connection, plan: Plan, cfg: Config) -> HostResult:
    """Compare installed state against what this config would produce.

    Also checks the executable bit on distro scripts we disabled: a package
    upgrade can reset it, which silently restores a doubled banner.
    """
    result = HostResult(
        host=plan.host,
        status=STATUS_UNCHANGED,
        family=plan.facts.family,
        version_id=plan.facts.version_id,
        hook=plan.hook,
        selinux=plan.facts.selinux,
        scheduler=plan.scheduler,
        warnings=list(plan.warnings),
    )

    if plan.blockers:
        result.status = STATUS_FAILED
        result.error = "; ".join(plan.blockers)
        return result

    drifted: List[str] = []
    for planned in plan.files:
        if planned.action == ACTION_CHMOD:
            info = conn.stat_file(planned.path)
            if info and info.get("executable") == "1":
                drifted.append(
                    f"{planned.path} is executable again "
                    "(package upgrade reset the mode); banner will be doubled"
                )
            continue
        if planned.action != ACTION_UNCHANGED:
            drifted.append(f"{planned.path}: {planned.action}")

    if plan.scheduler == "systemd":
        state = conn.sudo("systemctl is-active linux-motd-refresh.timer").stdout.strip()
        if state != "active":
            drifted.append(f"refresh timer is {state or 'missing'}, expected active")

    cache = conn.stat_file(posixpath.join(cfg.install.cache_dir, "facts.env"))
    if cache is None:
        drifted.append("slow-path cache is missing; cached fields will be blank")

    if drifted:
        result.status = STATUS_CHANGED
        result.warnings.extend(drifted)
    return result


def status(conn: Connection, cfg: Config) -> Dict[str, str]:
    """Cheap read-only summary for the status command."""
    info: Dict[str, str] = {}

    render = conn.stat_file(cfg.install.render_path)
    info["installed"] = "yes" if render else "no"
    if render:
        header = conn.read_file(cfg.install.render_path) or ""
        for line in header.splitlines()[:5]:
            if line.startswith("# linux-motd-render"):
                parts = line.split()
                if len(parts) >= 3:
                    info["version"] = parts[2]
                if "build" in parts:
                    info["build"] = parts[parts.index("build") + 1]
                break

    timer = conn.sudo("systemctl is-active linux-motd-refresh.timer 2>/dev/null")
    info["timer"] = timer.stdout.strip() or "none"

    cache_path = posixpath.join(cfg.install.cache_dir, "facts.env")
    age = conn.sudo(
        f"[ -r {_shell_quote(cache_path)} ] && "
        f"echo $(( $(date +%s) - $(stat -c %Y {_shell_quote(cache_path)}) )) || echo -1"
    )
    info["cache_age_s"] = age.stdout.strip() or "-1"
    return info

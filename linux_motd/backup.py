"""Backups, manifests and rollback.

Two rules here were paid for in linux-harden and are not negotiable.

1. Backups are written and committed to disk BEFORE any change begins, and are
   never deleted on the failure path. linux-harden discarded backups when apply
   output was truncated, which left hosts changed and unrecoverable.

2. The manifest records `existed: false` for every path that did not exist. On
   rollback those files are DELETED, not merely reverted. Almost every path this
   tool installs is new; a rollback that only restores what was already there
   leaves the banner in place and reports success.
"""

from __future__ import annotations

import json
import posixpath
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Dict, List, Optional

from .errors import HostError
from .ssh_exec import Connection, _shell_quote
from .version import __version__, build_stamp

MANIFEST_NAME = "manifest.json"


@dataclass
class BackedUpFile:
    path: str
    existed: bool
    sha256: Optional[str] = None
    mode: Optional[str] = None
    owner: Optional[str] = None
    selinux_context: Optional[str] = None
    backup: Optional[str] = None  # relative path inside the generation dir
    executable: Optional[bool] = None
    link: bool = False


@dataclass
class Manifest:
    tool_version: str
    build_stamp: str
    host: str
    taken_at: str
    generation: str
    selinux: str
    files: List[BackedUpFile] = field(default_factory=list)
    distro_script_modes: Dict[str, str] = field(default_factory=dict)
    created_timer: bool = False
    scheduler: str = ""
    # Directories this run is about to create, for rollback to take away again.
    created_dirs: List[str] = field(default_factory=list)

    def to_json(self) -> str:
        payload = asdict(self)
        return json.dumps(payload, indent=2, sort_keys=True)

    @staticmethod
    def from_json(raw: str) -> Manifest:
        data = json.loads(raw)
        files = [BackedUpFile(**f) for f in data.pop("files", [])]
        return Manifest(files=files, **data)


def generation_id() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H%M%SZ")


def take_backup(
    conn: Connection,
    paths: List[str],
    *,
    backup_dir: str,
    selinux: str,
    require_free_kb: int = 10240,
    distro_script_modes: Optional[Dict[str, str]] = None,
    scheduler: str = "",
    created_dirs: Optional[List[str]] = None,
) -> Manifest:
    """Copy every listed path into a fresh generation directory and write the manifest.

    Paths that do not exist are recorded with existed=false so rollback knows to
    delete them.
    """
    generation = generation_id()
    gen_dir = posixpath.join(backup_dir, generation)

    free = _free_kb(conn, backup_dir)
    if free is not None and free < require_free_kb:
        raise HostError(
            conn.host,
            f"insufficient space for backups in {backup_dir}: "
            f"{free} KB free, {require_free_kb} KB required",
        )

    manifest = Manifest(
        tool_version=__version__,
        build_stamp=build_stamp(),
        host=conn.host,
        taken_at=datetime.now(timezone.utc).isoformat(timespec="seconds"),
        generation=generation,
        selinux=selinux,
        distro_script_modes=dict(distro_script_modes or {}),
        scheduler=scheduler,
        created_dirs=list(created_dirs or []),
    )

    # The last level without -p: two runs must never share a generation.
    conn.sudo(
        f"umask 077 && mkdir -p {_shell_quote(backup_dir)} && mkdir {_shell_quote(gen_dir)}"
    ).require("create backup directory", conn.host)

    for path in paths:
        info = conn.stat_file(path)
        if info is None:
            manifest.files.append(BackedUpFile(path=path, existed=False))
            continue

        relative = path.lstrip("/")
        destination = posixpath.join(gen_dir, relative)
        conn.sudo(
            f"mkdir -p {_shell_quote(posixpath.dirname(destination))} && "
            f"cp -a {_shell_quote(path)} {_shell_quote(destination)}"
        ).require(f"back up {path}", conn.host)

        manifest.files.append(
            BackedUpFile(
                path=path,
                existed=True,
                sha256=info.get("sha256") or None,
                mode=info.get("mode") or None,
                owner=info.get("owner") or None,
                selinux_context=info.get("selinux") or None,
                backup=relative,
                executable=info.get("executable") == "1",
                link=info.get("link") == "1",
            )
        )

    conn.write_file(
        posixpath.join(gen_dir, MANIFEST_NAME),
        manifest.to_json(),
        mode=0o600,
        selinux=False,
    )
    return manifest


def list_generations(conn: Connection, backup_dir: str) -> List[str]:
    result = conn.sudo(
        f"ls -1 {_shell_quote(backup_dir)} 2>/dev/null | sort"
    )
    if not result.ok:
        return []
    return [line.strip() for line in result.stdout.splitlines() if line.strip()]


def read_manifest(conn: Connection, backup_dir: str, generation: str) -> Manifest:
    path = posixpath.join(backup_dir, generation, MANIFEST_NAME)
    raw = conn.read_file(path)
    if not raw:
        raise HostError(conn.host, f"no manifest in backup generation {generation}")
    try:
        manifest = Manifest.from_json(raw)
    except (ValueError, TypeError) as exc:
        raise HostError(conn.host, f"corrupt manifest in {generation}: {exc}") from exc
    manifest.generation = generation  # it may have been renamed by retire()
    return manifest


def latest_generation(conn: Connection, backup_dir: str) -> Optional[str]:
    generations = active_generations(conn, backup_dir)
    return generations[-1] if generations else None


def active_generations(conn: Connection, backup_dir: str) -> List[str]:
    """Generations of the current installation, oldest first."""
    return [g for g in list_generations(conn, backup_dir) if g[0].isdigit()]


def baseline(conn: Connection, backup_dir: str) -> Optional[Manifest]:
    """The state before linux-motd, or None when there are no backups.

    A later push can touch a path the first one did not, so this takes the oldest
    record of every path over all generations. `backup` is relative to backup_dir.
    """
    generations = active_generations(conn, backup_dir)
    if not generations:
        return None
    merged: Optional[Manifest] = None
    seen = set()
    for generation in generations:
        manifest = read_manifest(conn, backup_dir, generation)
        for entry in manifest.files:
            entry.backup = posixpath.join(
                generation, entry.backup or entry.path.lstrip("/"))
        if merged is None:
            merged = manifest
            merged.generation = ""
            seen = {entry.path for entry in manifest.files}
            continue
        for entry in manifest.files:
            if entry.path not in seen:
                seen.add(entry.path)
                merged.files.append(entry)
        merged.distro_script_modes = {
            **manifest.distro_script_modes, **merged.distro_script_modes}
        merged.created_dirs += [
            d for d in manifest.created_dirs if d not in merged.created_dirs]
    return merged


def retire(conn: Connection, backup_dir: str) -> None:
    """Set the generations of a removed installation aside.

    The next installation starts with its own baseline. The files stay, and
    `rollback --generation removed-...` can still reach them.
    """
    for generation in active_generations(conn, backup_dir):
        source = posixpath.join(backup_dir, generation)
        target = posixpath.join(backup_dir, f"removed-{generation}")
        conn.sudo(f"mv {_shell_quote(source)} {_shell_quote(target)}").require(
            f"set {generation} aside", conn.host)


def restore(conn: Connection, backup_dir: str, manifest: Manifest) -> List[str]:
    """Restore a generation. Returns a list of actions taken, for the report.

    Files recorded as existed=false are removed. This is the sysctl rollback bug
    from linux-harden: restoring only what was there leaves new files behind and
    the change survives the rollback.
    """
    gen_dir = posixpath.join(backup_dir, manifest.generation)
    actions: List[str] = []

    for entry in manifest.files:
        quoted = _shell_quote(entry.path)
        if entry.path in manifest.distro_script_modes:
            continue  # only the mode was changed; a package may have updated the rest
        if not entry.existed:
            conn.sudo(f"rm -f {quoted}").require(f"remove {entry.path}", conn.host)
            actions.append(f"removed {entry.path}")
            continue

        source = posixpath.join(gen_dir, entry.backup or entry.path.lstrip("/"))
        conn.sudo(
            f"mkdir -p {_shell_quote(posixpath.dirname(entry.path))} && "
            # Without --remove-destination cp would write through a symlink.
            f"cp -a --remove-destination {_shell_quote(source)} {quoted}"
        ).require(f"restore {entry.path}", conn.host)

        if entry.mode:
            # Never through a symlink: the link itself has no mode to restore,
            # and the target is not ours. Disabled scripts are handled below.
            conn.sudo(f"[ -L {quoted} ] || chmod {_shell_quote(entry.mode)} {quoted}").require(
                f"restore the mode of {entry.path}", conn.host)
        if entry.owner:
            conn.sudo(f"chown -h {_shell_quote(entry.owner)} {quoted}")
        if manifest.selinux != "disabled":
            conn.sudo(f"command -v restorecon >/dev/null 2>&1 && restorecon -F {quoted} || true")
        actions.append(f"restored {entry.path}")

    # Executable bits on distro-shipped update-motd.d scripts we disabled.
    for path, mode in manifest.distro_script_modes.items():
        if not mode:
            continue
        quoted = _shell_quote(path)
        if mode == "777":
            # Manifests from 1.0.0 hold the link's own mode here, not the
            # script's. A world-writable script that root runs is never right.
            mode = "755"
        conn.sudo(f"[ ! -e {quoted} ] || chmod {_shell_quote(mode)} {quoted}").require(
            f"restore the mode of {path}", conn.host)
        actions.append(f"restored mode {mode} on {path}")

    for directory in manifest.created_dirs:
        remove_cache(conn, directory)

    return actions


def remove_cache(conn: Connection, directory: str) -> None:
    """Delete our cache files, and the directory if nothing else is in it."""
    quoted = _shell_quote(directory)
    conn.sudo(
        f"rm -f {quoted}/facts.env {quoted}/facts.env.tmp.* ; rmdir {quoted} 2>/dev/null || true"
    )


def verify_restore(conn: Connection, manifest: Manifest) -> List[str]:
    """Confirm the rollback actually landed. Returns a list of problems."""
    problems: List[str] = []
    for entry in manifest.files:
        if entry.path in manifest.distro_script_modes:
            continue
        info = conn.stat_file(entry.path)
        if not entry.existed:
            if info is not None:
                problems.append(f"{entry.path} still present after rollback")
            continue
        if info is None:
            problems.append(f"{entry.path} missing after rollback")
            continue
        if entry.sha256 and info.get("sha256") and info["sha256"] != entry.sha256:
            problems.append(f"{entry.path} content differs from the backup")
    return problems


def prune(conn: Connection, backup_dir: str, keep: int) -> List[str]:
    """Drop old generations, oldest first.

    The first generation is the state before linux-motd touched the host and is
    what `remove` restores, so it always stays, together with the latest one and any
    that was the first to touch some file.

    Only ever called after a successful run. A failed run leaves every backup
    in place.
    """
    keep = max(keep, 2)
    generations = active_generations(conn, backup_dir)
    if len(generations) <= keep:
        return []
    seen = {f.path for f in read_manifest(conn, backup_dir, generations[0]).files}
    doomed = []
    for generation in generations[1 : len(generations) - keep + 1]:
        paths = {f.path for f in read_manifest(conn, backup_dir, generation).files}
        if paths - seen:
            seen |= paths  # the only record of what these files were before us
        else:
            doomed.append(generation)
    for generation in doomed:
        conn.sudo(f"rm -rf {_shell_quote(posixpath.join(backup_dir, generation))}")
    return doomed


def _free_kb(conn: Connection, path: str) -> Optional[int]:
    """Free space where path is, or will be once it is created."""
    result = conn.sudo(
        f"d={_shell_quote(path)}; while [ ! -d \"$d\" ]; do d=$(dirname \"$d\"); done; "
        "df -P \"$d\" 2>/dev/null | awk 'NR==2{print $4}'"
    )
    try:
        return int(result.stdout.strip())
    except ValueError:
        return None

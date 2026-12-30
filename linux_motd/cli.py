"""Command line interface.

Exit codes:
  0  all hosts succeeded
  1  at least one host failed
  2  config, inventory or template error (nothing was contacted)
  3  nothing to do
  4  aborted by the operator
  5  partial apply, rollback performed, needs a human
"""

from __future__ import annotations

import argparse
import concurrent.futures
import getpass
import os
import sys
import threading
import time
from datetime import datetime, timezone
from typing import List, Optional, Sequence, Tuple

from linux_fleet_common import ResolvedHost, load_inventory

from . import fields as field_registry
from .config import Config, load_config
from .detect import detect
from .errors import (
    ConfigError,
    FleetError,
    HostError,
    InventoryError,
    PartialApplyError,
    TemplateError,
    UserAbort,
)
from .installer import (
    STATUS_FAILED,
    STATUS_ROLLED_BACK,
    STATUS_SKIPPED,
    FileResult,
    HostResult,
    apply_plan,
    restore_plan,
)
from .installer import remove as remove_install
from .installer import rollback as rollback_install
from .installer import status as read_status
from .installer import verify as verify_install
from .planner import build_plan
from .report import (
    Approver,
    Printer,
    build_run_json,
    colour_enabled,
    print_summary,
    render_plan,
    write_json,
    write_xlsx,
)
from .ssh_exec import Connection, connection_from_host
from .template import Template, parse
from .version import __version__, build_stamp, version_string

EXIT_OK = 0
EXIT_HOST_FAILED = 1
EXIT_CONFIG = 2
EXIT_NOTHING = 3
EXIT_ABORTED = 4
EXIT_PARTIAL = 5

_print_lock = threading.Lock()


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="linux-motd",
        description="Fleet MOTD editor. Push a consistent login banner over SSH.",
        epilog="Documentation: https://lfme.kosir.info",
    )
    parser.add_argument("--version", action="version", version=version_string())

    parser.add_argument("-i", "--inventory", default="inventory.yaml")
    parser.add_argument("-c", "--config", default=None)
    parser.add_argument("-t", "--template", default="motd.tmpl")
    parser.add_argument("--issue-template", default=None)
    parser.add_argument("-H", "--host", action="append", dest="hosts", default=[])
    parser.add_argument("-g", "--group", action="append", dest="groups", default=[])
    parser.add_argument("--limit", type=int, default=None)
    parser.add_argument("--concurrency", type=int, default=None)
    parser.add_argument("--timeout", type=int, default=None)
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--yes", action="store_true", help="skip approval prompts")
    parser.add_argument(
        "--adopt",
        action="store_true",
        help="allow overwriting a hand-written /etc/issue (still prompts separately)",
    )
    parser.add_argument("--enable-issue", action="store_true")
    parser.add_argument("--color", choices=("auto", "always", "never"), default="auto")
    parser.add_argument("--report", metavar="PATH.xlsx", default=None)
    parser.add_argument("--json", metavar="PATH", dest="json_path", default=None)
    parser.add_argument("--generation", default=None, help="backup generation for rollback")
    parser.add_argument("--ask-ssh-pass", action="store_true")
    parser.add_argument("--sudo-pass-same-as-ssh", action="store_true")
    parser.add_argument("--ask-sudo-pass", action="store_true")
    parser.add_argument("-v", "--verbose", action="count", default=0)

    parser.add_argument(
        "command",
        choices=(
            "preview", "plan", "push", "status", "verify",
            "rollback", "remove", "fields",
        ),
    )
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    printer = Printer(colour=colour_enabled(args.color), verbose=args.verbose)

    printer.write(printer.dim(f"linux-motd {__version__} build {build_stamp()}"))

    if args.command == "fields":
        return _cmd_fields(printer)

    try:
        cfg = load_config(args.config)
        _apply_overrides(cfg, args)
        inventory = load_inventory(args.inventory)
        selected = inventory.select(
            hosts=args.hosts or None, groups=args.groups or None, limit=args.limit
        )
        motd_template, issue_template = _load_templates(args, cfg)
    except (ConfigError, InventoryError, TemplateError) as exc:
        printer.error(str(exc))
        return EXIT_CONFIG

    if not len(selected):
        printer.write("no hosts selected")
        return EXIT_NOTHING

    try:
        ssh_password, sudo_password = _credentials(args, selected.hosts)
    except UserAbort as exc:
        printer.error(str(exc))
        return EXIT_ABORTED

    approver = Approver(printer, assume_yes=args.yes)
    started = datetime.now(timezone.utc)

    if args.command == "preview":
        return _cmd_preview(
            selected.hosts[0], cfg, motd_template, issue_template,
            ssh_password, sudo_password, printer, args,
        )

    results = _run_fleet(
        selected.hosts, cfg, motd_template, issue_template,
        ssh_password, sudo_password, printer, approver, args,
    )
    finished = datetime.now(timezone.utc)

    print_summary(results, printer)
    _write_reports(args, results, started, finished, printer)

    return _exit_code(results)


# ---------------------------------------------------------------------------
# Setup helpers
# ---------------------------------------------------------------------------


def _apply_overrides(cfg: Config, args: argparse.Namespace) -> None:
    if args.concurrency is not None:
        cfg.ssh.concurrency = args.concurrency
    if args.timeout is not None:
        cfg.ssh.timeout = args.timeout
    if args.enable_issue:
        cfg.issue.enabled = True
    if args.adopt:
        cfg.issue.adopt_unmanaged = True
    cfg.render.color = args.color


def _load_templates(
    args: argparse.Namespace, cfg: Config
) -> Tuple[Template, Optional[Template]]:
    if not os.path.exists(args.template):
        raise TemplateError(f"template not found: {args.template}")
    with open(args.template, encoding="utf-8") as handle:
        motd = parse(handle.read(), origin=args.template)

    issue = None
    if cfg.issue.enabled:
        path = args.issue_template or cfg.issue.template
        if not os.path.exists(path):
            raise TemplateError(
                f"issue template not found: {path}. "
                "Pre-auth banner support needs its own template; the motd template "
                "cannot be reused because most of its fields are not permitted there."
            )
        with open(path, encoding="utf-8") as handle:
            issue = parse(handle.read(), origin=path)
    return motd, issue


def _credentials(
    args: argparse.Namespace, hosts: Sequence[ResolvedHost]
) -> Tuple[Optional[str], Optional[str]]:
    """Prompt once for the fleet. Passwords never reach argv or the report."""
    needs_ssh = args.ask_ssh_pass or any(h.auth == "password" for h in hosts)
    ssh_password = None
    sudo_password = None

    if needs_ssh:
        env = os.environ.get("LINUX_MOTD_SSH_PASSWORD")
        ssh_password = env or getpass.getpass("SSH password: ")
        if not ssh_password:
            raise UserAbort("no SSH password supplied")

    if args.sudo_pass_same_as_ssh:
        sudo_password = ssh_password
    elif args.ask_sudo_pass:
        sudo_password = getpass.getpass("sudo password: ")
    else:
        env = os.environ.get("LINUX_MOTD_SUDO_PASSWORD")
        if env:
            sudo_password = env
        elif any(h.sudo and h.sudo_password == "same" for h in hosts):
            sudo_password = ssh_password

    return ssh_password, sudo_password


# ---------------------------------------------------------------------------
# Commands
# ---------------------------------------------------------------------------


def _cmd_fields(printer: Printer) -> int:
    printer.write()
    printer.write(printer.bold("Template fields"))
    printer.write()
    by_cost = {"fast": [], "slow": [], "meta": []}
    for name, field in sorted(field_registry.REGISTRY.items()):
        by_cost[field.cost].append((name, field))

    labels = {
        "fast": "Fast path (read at every login)",
        "slow": "Slow path (refresh timer, read from cache)",
        "meta": "Metadata (from inventory, no target cost)",
    }
    for cost in ("fast", "slow", "meta"):
        printer.write(printer.bold(labels[cost]))
        for name, field in by_cost[cost]:
            flags = []
            if field.issue_ok:
                flags.append("issue-ok")
            if field.threshold:
                flags.append(f"warn:{field.threshold}")
            suffix = printer.dim("  [" + ", ".join(flags) + "]") if flags else ""
            printer.write(f"  {name:<26}{field.description}{suffix}")
        printer.write()

    printer.write(printer.dim(
        "Only meta.* fields are permitted in a pre-auth banner (/etc/issue). "
        "Everything else is rejected at template load time."
    ))
    return EXIT_OK


def _cmd_preview(
    host: ResolvedHost,
    cfg: Config,
    motd_template: Template,
    issue_template: Optional[Template],
    ssh_password: Optional[str],
    sudo_password: Optional[str],
    printer: Printer,
    args: argparse.Namespace,
) -> int:
    """Render against one host's live facts. Writes nothing to the target."""
    conn = connection_from_host(
        host, password=ssh_password, sudo_password=sudo_password, cfg=cfg
    )
    try:
        with conn:
            conn.check_sudo()
            facts = detect(conn)
            plan = build_plan(
                conn, host, cfg, facts, motd_template, issue_template,
                adopt=cfg.issue.adopt_unmanaged,
            )
            if plan.blockers:
                printer.error("; ".join(plan.blockers))
                return EXIT_HOST_FAILED
            render_file = next(
                (f for f in plan.files if f.path == cfg.install.render_path), None
            )
            if render_file is None or render_file.content is None:
                printer.error("nothing to preview")
                return EXIT_NOTHING

            # There is no tty here, and without this the renderer stays silent.
            result = conn.sudo_script(
                "LINUX_MOTD_STATIC=1\nexport LINUX_MOTD_STATIC\n"
                + render_file.content + "\n",
                timeout=cfg.ssh.timeout,
            ).require("render", host.name)
            printer.write()
            printer.write(printer.dim(f"--- {host.name}: rendered banner ---"))
            sys.stdout.write(result.stdout)
            printer.write(printer.dim("--- end ---"))

            if plan.rendered_issue:
                printer.write()
                printer.write(printer.dim("--- pre-auth banner (/etc/issue) ---"))
                sys.stdout.write(plan.rendered_issue)
                printer.write(printer.dim("--- end ---"))

            for warning in plan.warnings:
                printer.warn(warning)
    except FleetError as exc:
        printer.error(str(exc))
        return EXIT_HOST_FAILED
    return EXIT_OK


def _run_fleet(
    hosts: Sequence[ResolvedHost],
    cfg: Config,
    motd_template: Template,
    issue_template: Optional[Template],
    ssh_password: Optional[str],
    sudo_password: Optional[str],
    printer: Printer,
    approver: Approver,
    args: argparse.Namespace,
) -> List[HostResult]:
    """Plan concurrently, then apply serially so the approval gate stays coherent."""
    plans: List[Tuple[ResolvedHost, Optional[object], Optional[Exception]]] = []

    def probe(host: ResolvedHost):
        conn = connection_from_host(
            host, password=ssh_password, sudo_password=sudo_password, cfg=cfg
        )
        conn.connect()
        try:
            conn.check_sudo()
            facts = detect(conn)
            plan = build_plan(
                conn, host, cfg, facts, motd_template, issue_template,
                adopt=cfg.issue.adopt_unmanaged,
            )
            return conn, plan
        except Exception:
            conn.close()
            raise

    with concurrent.futures.ThreadPoolExecutor(max_workers=cfg.ssh.concurrency) as pool:
        futures = {pool.submit(probe, h): h for h in hosts}
        for future in concurrent.futures.as_completed(futures):
            host = futures[future]
            try:
                conn, plan = future.result()
                plans.append((host, (conn, plan), None))
            except Exception as exc:  # noqa: BLE001 - isolated per host
                plans.append((host, None, exc))

    order = {h.name: i for i, h in enumerate(hosts)}
    plans.sort(key=lambda entry: order[entry[0].name])

    results: List[HostResult] = []
    aborted = False

    for host, payload, error in plans:
        if error is not None:
            results.append(
                HostResult(host=host.name, status=STATUS_FAILED, error=str(error))
            )
            continue

        conn, plan = payload
        try:
            if aborted:
                results.append(HostResult(host=host.name, status=STATUS_SKIPPED,
                                          error="aborted before this host",
                                          aborted=True))
                continue

            restoring = args.command in ("rollback", "remove")
            if restoring:
                plan = restore_plan(conn, cfg, plan, args.command, args.generation)

            with _print_lock:
                render_plan(plan, printer)

            if args.command in ("plan", "verify", "status"):
                results.append(_readonly_command(args.command, conn, plan, cfg, printer))
                continue

            if restoring:
                if args.dry_run:
                    results.append(_dry_run_result(plan, args.command, cfg))
                    continue
                if plan.files and not approver.ask(plan):
                    results.append(HostResult(host=host.name, status=STATUS_SKIPPED))
                    continue
                if args.command == "rollback":
                    results.append(rollback_install(conn, cfg, args.generation))
                else:
                    results.append(remove_install(conn, cfg))
                continue

            # push
            if plan.blockers:
                results.append(apply_plan(conn, plan, cfg, dry_run=args.dry_run))
                continue

            if plan.needs_adoption and not args.dry_run:
                _handle_adoption(conn, plan, cfg, approver, args, printer, host,
                                 motd_template, issue_template)

            if not plan.changed:
                results.append(HostResult(host=host.name, status="unchanged",
                                          hook=plan.hook, scheduler=plan.scheduler))
                continue

            if not args.dry_run and not approver.ask(plan):
                results.append(HostResult(host=host.name, status=STATUS_SKIPPED))
                continue

            start = time.monotonic()
            result = apply_plan(conn, plan, cfg, dry_run=args.dry_run)
            result.duration_ms = int((time.monotonic() - start) * 1000)
            results.append(result)

        except UserAbort as exc:
            aborted = True
            results.append(HostResult(host=host.name, status=STATUS_SKIPPED,
                                      error=str(exc), aborted=True))
        except PartialApplyError as exc:
            results.append(HostResult(host=host.name, status=STATUS_ROLLED_BACK,
                                      error=str(exc)))
        except (HostError, FleetError) as exc:
            results.append(HostResult(host=host.name, status=STATUS_FAILED,
                                      error=str(exc)))
        except Exception as exc:  # noqa: BLE001 - one host never ends the run
            results.append(HostResult(host=host.name, status=STATUS_FAILED,
                                      error=f"{type(exc).__name__}: {exc}"))
        finally:
            conn.close()

    return results


def _dry_run_result(plan, command: str, cfg: Config) -> HostResult:
    if not plan.files:
        return HostResult(host=plan.host, status=STATUS_FAILED,
                          error=f"no backups found in {cfg.safety.backup_dir}")
    return HostResult(
        host=plan.host,
        status="changed",
        hook=plan.hook,
        scheduler=plan.scheduler,
        files=[FileResult(path=f.path, action=f.action, note=f.note) for f in plan.files],
    )


def _readonly_command(
    command: str, conn: Connection, plan, cfg: Config, printer: Printer
) -> HostResult:
    if command == "verify":
        return verify_install(conn, plan, cfg)
    if command == "status":
        info = read_status(conn, cfg)
        with _print_lock:
            summary = "  ".join(f"{k}={v}" for k, v in info.items())
            printer.write(f"  {summary}")
        return HostResult(host=plan.host, status="unchanged", hook=plan.hook,
                          scheduler=plan.scheduler)
    if plan.blockers:
        return HostResult(host=plan.host, status=STATUS_FAILED, hook=plan.hook,
                          scheduler=plan.scheduler, warnings=list(plan.warnings),
                          error="; ".join(plan.blockers))
    return HostResult(
        host=plan.host,
        status="changed" if plan.changed else "unchanged",
        hook=plan.hook,
        scheduler=plan.scheduler,
        warnings=list(plan.warnings),
    )


def _handle_adoption(
    conn, plan, cfg, approver, args, printer, host, motd_template, issue_template
) -> None:
    """Separate gate. --yes alone does not adopt; --yes --adopt together does."""
    for path in list(plan.needs_adoption):
        existing = conn.read_file(path) or ""
        if args.yes and args.adopt:
            approved = True
        elif not args.adopt:
            with _print_lock:
                printer.warn(
                    f"{path} left unchanged: hand-written content, no sentinels. "
                    "Pass --adopt to wrap and preserve it."
                )
            continue
        else:
            with _print_lock:
                approved = approver.ask_adopt(host.name, path, existing)
        if not approved:
            continue

        cfg.issue.adopt_unmanaged = True
        refreshed = build_plan(
            conn, host, cfg, plan.facts, motd_template, issue_template, adopt=True
        )
        plan.files = refreshed.files
        plan.needs_adoption = refreshed.needs_adoption
        plan.warnings = refreshed.warnings


def _write_reports(
    args: argparse.Namespace,
    results: Sequence[HostResult],
    started: datetime,
    finished: datetime,
    printer: Printer,
) -> None:
    if not args.json_path and not args.report:
        return
    payload = build_run_json(
        args.command, results, started_at=started, finished_at=finished,
        dry_run=args.dry_run,
    )
    if args.json_path:
        write_json(payload, args.json_path)
        printer.write(printer.dim(f"wrote {args.json_path}"))
    if args.report:
        problem = write_xlsx(payload, args.report)
        if problem:
            printer.warn(problem)
        else:
            printer.write(printer.dim(f"wrote {args.report}"))


def _exit_code(results: Sequence[HostResult]) -> int:
    if any(r.status == STATUS_ROLLED_BACK for r in results):
        return EXIT_PARTIAL
    if any(r.status == STATUS_FAILED for r in results):
        return EXIT_HOST_FAILED
    if any(r.aborted for r in results):
        return EXIT_ABORTED
    if not results:
        return EXIT_NOTHING
    return EXIT_OK


def entrypoint() -> None:  # pragma: no cover - console script shim
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        print("\naborted", file=sys.stderr)
        sys.exit(EXIT_ABORTED)


if __name__ == "__main__":  # pragma: no cover
    entrypoint()

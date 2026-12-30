"""Run output: terminal rendering, approval prompts, JSON and xlsx reports.

Colour rules on the control node are the same four checks the on-target renderer
applies, for the same reason: someone will pipe this into a log.
"""

from __future__ import annotations

import json
import os
import re
import sys
import unicodedata
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Sequence

from .errors import UserAbort
from .installer import HostResult
from .planner import ACTION_UNCHANGED, Plan
from .version import __version__, build_stamp


def colour_enabled(mode: str = "auto", stream=None) -> bool:
    stream = stream or sys.stdout
    if mode == "always":
        return True
    if mode == "never":
        return False
    if os.environ.get("NO_COLOR"):
        return False
    term = os.environ.get("TERM", "")
    if not term or term == "dumb":
        return False
    return bool(getattr(stream, "isatty", lambda: False)())


def _visible(char: str) -> str:
    code = ord(char)
    if 0xDC80 <= code <= 0xDCFF:
        return f"\\x{code - 0xDC00:02x}"  # a byte that was not UTF-8
    if code < 0x100:
        return f"\\x{code:02x}"
    return f"\\u{code:04x}" if code < 0x10000 else f"\\U{code:08x}"


def clean(text: Any) -> str:
    """Text from a host, with everything a terminal would act on made visible.

    A host can put escape sequences into its os-release or an error message, and
    could otherwise repaint the plan the operator is about to approve.
    """
    return "".join(
        c if c in "\n\t" or unicodedata.category(c)[0] not in "C" else _visible(c)
        for c in str(text)
    )


# The colours of Printer itself, and nothing else.
_OWN_COLOUR = re.compile(r"(\033\[(?:0|1|2|31|32|33)m)")


class Printer:
    def __init__(self, colour: bool = False, verbose: int = 0):
        self.colour = colour
        self.verbose = verbose

    def _wrap(self, text: str, code: str) -> str:
        return f"\033[{code}m{text}\033[0m" if self.colour else text

    def bold(self, text: str) -> str:
        return self._wrap(text, "1")

    def red(self, text: str) -> str:
        return self._wrap(text, "31")

    def yellow(self, text: str) -> str:
        return self._wrap(text, "33")

    def green(self, text: str) -> str:
        return self._wrap(text, "32")

    def dim(self, text: str) -> str:
        return self._wrap(text, "2")

    def _emit(self, text: str, stream) -> None:
        """The only way out to the terminal, so nothing can forget to clean."""
        parts = _OWN_COLOUR.split(text) if self.colour else [text]
        text = "".join(p if i % 2 else clean(p) for i, p in enumerate(parts))
        encoding = getattr(stream, "encoding", None) or "utf-8"
        print(text.encode(encoding, "backslashreplace").decode(encoding), file=stream)

    def write(self, text: str = "") -> None:
        self._emit(text, sys.stdout)

    def error(self, text: str) -> None:
        self._emit(self.red(text), sys.stderr)

    def warn(self, text: str) -> None:
        self.write(self.yellow(f"  ! {text}"))


ACTION_LABELS = {
    "create": "create",
    "modify": "modify",
    "unchanged": "unchanged",
    "chmod": "chmod",
    "remove": "remove",
}


def render_plan(plan: Plan, printer: Printer, *, show_diff: bool = False) -> None:
    """show_diff: print what changes in existing files. With -v new files as well."""
    facts = plan.facts
    header = (
        f"{printer.bold(plan.host)}  "
        f"{facts.pretty or facts.family}  "
        f"hook={plan.hook}  scheduler={plan.scheduler}  selinux={facts.selinux}"
    )
    printer.write()
    printer.write(header)

    if plan.blockers:
        for blocker in plan.blockers:
            printer.write(printer.red(f"  BLOCKED  {blocker}"))
        return

    changed = [f for f in plan.files if f.action != ACTION_UNCHANGED]
    if plan.timer_off:
        printer.write("  refresh timer is not running, it will be started")
    elif not changed:
        printer.write(printer.dim("  no changes"))
    for planned in changed:
        label = ACTION_LABELS.get(planned.action, planned.action)
        if planned.action == "chmod":
            detail = f"-> {planned.new_mode}"
        elif planned.content is None:
            detail = ""
        else:
            detail = f"({planned.size()} B)"
        line = f"  {planned.path:<44} {label:<10} {detail}"
        printer.write(line.rstrip())
        if planned.note:
            printer.write(printer.dim(f"      {planned.note}"))

    for warning in plan.warnings:
        printer.warn(warning)

    if show_diff or printer.verbose:
        for planned in changed:
            if planned.current_content is None and not printer.verbose:
                continue
            diff = planned.diff()
            if diff:
                printer.write()
                printer.write(_colour_diff(diff, printer))


def _colour_diff(diff: str, printer: Printer) -> str:
    if not printer.colour:
        return diff
    out = []
    for line in diff.splitlines():
        if line.startswith("+") and not line.startswith("+++"):
            out.append(printer.green(line))
        elif line.startswith("-") and not line.startswith("---"):
            out.append(printer.red(line))
        elif line.startswith("@@"):
            out.append(printer.dim(line))
        else:
            out.append(line)
    return "\n".join(out)


def _prompt(question: str) -> str:
    try:
        return input(question).strip().lower()
    except EOFError:
        raise UserAbort("aborted by operator") from None


class Approver:
    """Approval gate with y/n/a/q/d semantics, matching linux-harden."""

    def __init__(self, printer: Printer, assume_yes: bool = False):
        self.printer = printer
        self.assume_yes = assume_yes
        self._all = False

    def ask(self, plan: Plan) -> bool:
        if self.assume_yes or self._all:
            return True
        if not sys.stdin.isatty():
            raise UserAbort(
                "approval required but stdin is not a terminal. "
                "Use --yes for unattended runs."
            )

        while True:
            answer = _prompt(
                f"Apply to {plan.host}? [y]es / [n]o / [a]ll / [q]uit / [d]etail: "
            )
            if answer in ("y", "yes"):
                return True
            if answer in ("n", "no", ""):
                return False
            if answer in ("a", "all"):
                self._all = True
                return True
            if answer in ("q", "quit"):
                raise UserAbort("aborted by operator")
            if answer in ("d", "detail"):
                for planned in plan.files:
                    if planned.action == ACTION_UNCHANGED:
                        continue
                    diff = planned.diff(context=5)
                    if diff:
                        self.printer.write()
                        self.printer.write(_colour_diff(diff, self.printer))
                continue
            self.printer.write("Please answer y, n, a, q or d.")

    def ask_adopt(self, host: str, path: str, existing: str) -> bool:
        """Separate gate for overwriting a hand-written /etc/issue.

        Deliberately not covered by 'all' at the main gate, and not by --yes on
        its own. Adoption overwrites something a person wrote; that is a
        different act from installing a banner and gets its own decision.
        """
        self.printer.write()
        self.printer.write(
            self.printer.yellow(
                f"{host}: {path} contains hand-written content with no linux-motd "
                "sentinels."
            )
        )
        self.printer.write(self.printer.dim("--- current content ---"))
        for line in existing.rstrip("\n").splitlines():
            self.printer.write(self.printer.dim(f"  {line}"))
        self.printer.write(self.printer.dim("--- end ---"))
        self.printer.write(
            "Adopting wraps this in sentinels and preserves it below the managed block."
        )

        if not sys.stdin.isatty():
            raise UserAbort(
                f"{path} needs adoption but stdin is not a terminal. "
                "Pass --yes --adopt together to allow this unattended."
            )
        answer = _prompt(f"Adopt {path} on {host}? [y]es / [n]o: ")
        return answer in ("y", "yes")


# ---------------------------------------------------------------------------
# Machine-readable output
# ---------------------------------------------------------------------------


def build_run_json(
    command: str,
    results: Sequence[HostResult],
    *,
    started_at: datetime,
    finished_at: datetime,
    dry_run: bool,
) -> Dict[str, Any]:
    summary = {
        "total": len(results),
        "changed": sum(1 for r in results if r.status == "changed"),
        "unchanged": sum(1 for r in results if r.status == "unchanged"),
        "skipped": sum(1 for r in results if r.status == "skipped"),
        "failed": sum(1 for r in results if r.status == "failed"),
        "rolled_back": sum(1 for r in results if r.status == "rolled_back"),
        "drifted": sum(1 for r in results if r.status == "drifted"),
    }
    return {
        "tool": "linux-motd",
        "version": __version__,
        "build_stamp": build_stamp(),
        "command": command,
        "started_at": started_at.astimezone(timezone.utc).isoformat(timespec="seconds"),
        "finished_at": finished_at.astimezone(timezone.utc).isoformat(timespec="seconds"),
        "dry_run": dry_run,
        "summary": summary,
        "hosts": [
            {
                "host": r.host,
                "status": r.status,
                "family": r.family,
                "version_id": r.version_id,
                "hook": r.hook,
                "selinux": r.selinux,
                "scheduler": r.scheduler,
                "backup_generation": r.backup_generation,
                "files": [
                    {
                        "path": f.path,
                        "action": f.action,
                        "sha256": f.sha256,
                        "verified": f.verified,
                        "note": f.note,
                    }
                    for f in r.files
                ],
                "duration_ms": r.duration_ms,
                "warnings": r.warnings,
                "error": r.error,
            }
            for r in results
        ],
    }


def _open_private(path: str):
    """Reports name hosts and their problems: private before the first byte."""
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    if hasattr(os, "fchmod"):
        os.fchmod(fd, 0o600)  # the file may have been there with a wider mode
    return os.fdopen(fd, "wb")


def write_json(payload: Dict[str, Any], path: str) -> None:
    with _open_private(path) as handle:
        handle.write((json.dumps(payload, indent=2, sort_keys=True) + "\n").encode("ascii"))


def write_xlsx(payload: Dict[str, Any], path: str) -> Optional[str]:
    """Per-host workbook. Returns an error string when openpyxl is unavailable.

    Every cell is written as text. A hostname that begins with '=' must never
    become a formula: a compromised host should not be able to hide a payload in
    its hostname and have it fire when the operator opens the report.
    """
    try:
        from openpyxl import Workbook
        from openpyxl.styles import Font, PatternFill
    except ImportError:
        return "openpyxl is not installed; skipping xlsx report (pip install openpyxl)"

    workbook = Workbook()
    sheet = workbook.active
    sheet.title = "Hosts"

    headers = [
        "Host", "Status", "Family", "Version", "Hook", "SELinux",
        "Scheduler", "Backup", "Files", "Duration (ms)", "Warnings", "Error",
    ]
    sheet.append(headers)
    for cell in sheet[1]:
        cell.font = Font(bold=True)

    fills = {
        "changed": PatternFill("solid", fgColor="C6EFCE"),
        "unchanged": PatternFill("solid", fgColor="F2F2F2"),
        "skipped": PatternFill("solid", fgColor="FFEB9C"),
        "failed": PatternFill("solid", fgColor="FFC7CE"),
        "rolled_back": PatternFill("solid", fgColor="FFC7CE"),
        "drifted": PatternFill("solid", fgColor="FFEB9C"),
    }

    for entry in payload["hosts"]:
        row = [
            _safe(entry["host"]),
            _safe(entry["status"]),
            _safe(entry.get("family")),
            _safe(entry.get("version_id")),
            _safe(entry.get("hook")),
            _safe(entry.get("selinux")),
            _safe(entry.get("scheduler")),
            _safe(entry.get("backup_generation")),
            _safe(str(len(entry.get("files") or []))),
            _safe(str(entry.get("duration_ms", 0))),
            _safe("; ".join(entry.get("warnings") or [])),
            _safe(entry.get("error") or ""),
        ]
        sheet.append(row)
        fill = fills.get(entry["status"])
        if fill:
            sheet.cell(row=sheet.max_row, column=2).fill = fill

    for column, width in zip("ABCDEFGHIJKL", (34, 12, 10, 10, 10, 11, 11, 22, 8, 14, 60, 60)):
        sheet.column_dimensions[column].width = width
    sheet.freeze_panes = "A2"

    meta = workbook.create_sheet("Run")
    for key in ("tool", "version", "build_stamp", "command", "started_at",
                "finished_at", "dry_run"):
        meta.append([key, _safe(str(payload.get(key)))])
    for key, value in payload["summary"].items():
        meta.append([f"summary.{key}", _safe(str(value))])
    meta.column_dimensions["A"].width = 20
    meta.column_dimensions["B"].width = 40

    with _open_private(path) as handle:
        workbook.save(handle)
    return None


def _safe(value: Optional[str]) -> str:
    """Neutralise anything Excel would treat as a formula."""
    # Control characters are not allowed in the file format, and a cell has a limit.
    text = "" if value is None else clean(value)[:32000]
    if text[:1] in ("=", "+", "-", "@"):
        return "'" + text
    return text


def print_summary(results: Sequence[HostResult], printer: Printer) -> None:
    counts: Dict[str, int] = {}
    for result in results:
        counts[result.status] = counts.get(result.status, 0) + 1

    printer.write()
    parts: List[str] = []
    for status in ("changed", "unchanged", "skipped", "failed", "rolled_back",
                   "drifted"):
        if counts.get(status):
            label = f"{counts[status]} {status}"
            if status in ("failed", "rolled_back"):
                label = printer.red(label)
            elif status in ("skipped", "drifted"):
                label = printer.yellow(label)
            parts.append(label)
    printer.write("  ".join(parts) if parts else "nothing to do")

    for result in results:
        if result.error:
            printer.write(printer.red(f"  {result.host}: {result.error}"))
        for line in result.drift:
            printer.write(printer.yellow(f"  {result.host}: {line}"))

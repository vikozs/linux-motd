"""Report generation and formula neutralisation."""

import os
from datetime import datetime, timezone

from linux_motd.installer import FileResult, HostResult
from linux_motd.report import _safe, build_run_json, colour_enabled, write_json


def result(**kwargs) -> HostResult:
    base = dict(host="web01", status="changed", family="rhel", version_id="9.4",
                hook="both", selinux="enforcing", scheduler="systemd")
    base.update(kwargs)
    return HostResult(**base)


def test_summary_counts_every_status():
    payload = build_run_json(
        "push",
        [
            result(status="changed"),
            result(host="web02", status="unchanged"),
            result(host="web03", status="failed", error="unreachable"),
            result(host="web04", status="rolled_back"),
            result(host="web05", status="skipped"),
        ],
        started_at=datetime.now(timezone.utc),
        finished_at=datetime.now(timezone.utc),
        dry_run=False,
    )
    summary = payload["summary"]
    assert summary["total"] == 5
    assert summary["changed"] == 1
    assert summary["failed"] == 1
    assert summary["rolled_back"] == 1
    assert summary["skipped"] == 1


def test_build_stamp_is_recorded():
    payload = build_run_json(
        "push", [], started_at=datetime.now(timezone.utc),
        finished_at=datetime.now(timezone.utc), dry_run=False,
    )
    assert payload["build_stamp"]
    assert payload["tool"] == "linux-motd"


def test_files_carry_verification_state():
    entry = result(files=[FileResult(path="/etc/motd", action="create",
                                     sha256="abc", verified=True)])
    payload = build_run_json(
        "push", [entry], started_at=datetime.now(timezone.utc),
        finished_at=datetime.now(timezone.utc), dry_run=False,
    )
    assert payload["hosts"][0]["files"][0]["verified"] is True


def test_json_written_and_readable(tmp_path):
    path = tmp_path / "run.json"
    payload = build_run_json(
        "push", [result()], started_at=datetime.now(timezone.utc),
        finished_at=datetime.now(timezone.utc), dry_run=False,
    )
    write_json(payload, str(path))
    assert path.exists()
    assert '"linux-motd"' in path.read_text()


# ---------------------------------------------------------------------------
# Formula neutralisation
# ---------------------------------------------------------------------------


def test_formula_prefixes_are_neutralised():
    # A compromised host must not be able to hide a payload in its hostname and
    # have it fire when the operator opens the report.
    assert _safe("=cmd|'/c calc'!A1").startswith("'")
    assert _safe("+1+1").startswith("'")
    assert _safe("-1-1").startswith("'")
    assert _safe("@SUM(A1)").startswith("'")


def test_ordinary_values_are_untouched():
    assert _safe("web01.example.com") == "web01.example.com"
    assert _safe("") == ""
    assert _safe(None) == ""


# ---------------------------------------------------------------------------
# Colour detection
# ---------------------------------------------------------------------------


class FakeStream:
    def __init__(self, tty: bool):
        self._tty = tty

    def isatty(self) -> bool:
        return self._tty


def test_colour_never_and_always(monkeypatch):
    monkeypatch.setenv("TERM", "xterm")
    monkeypatch.delenv("NO_COLOR", raising=False)
    assert colour_enabled("always", FakeStream(False)) is True
    assert colour_enabled("never", FakeStream(True)) is False


def test_colour_auto_requires_a_tty(monkeypatch):
    monkeypatch.setenv("TERM", "xterm")
    monkeypatch.delenv("NO_COLOR", raising=False)
    assert colour_enabled("auto", FakeStream(True)) is True
    assert colour_enabled("auto", FakeStream(False)) is False


def test_no_color_env_wins(monkeypatch):
    # Honouring NO_COLOR is one line and is the difference between a tool that
    # plays well in someone else's pipeline and one that does not.
    monkeypatch.setenv("TERM", "xterm")
    monkeypatch.setenv("NO_COLOR", "1")
    assert colour_enabled("auto", FakeStream(True)) is False


def test_dumb_terminal_suppresses_colour(monkeypatch):
    monkeypatch.setenv("TERM", "dumb")
    monkeypatch.delenv("NO_COLOR", raising=False)
    assert colour_enabled("auto", FakeStream(True)) is False


def test_unset_term_suppresses_colour(monkeypatch):
    monkeypatch.delenv("TERM", raising=False)
    monkeypatch.delenv("NO_COLOR", raising=False)
    assert colour_enabled("auto", FakeStream(True)) is False

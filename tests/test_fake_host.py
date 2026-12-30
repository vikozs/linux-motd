"""End-to-end runs of the CLI against fake hosts (see conftest.py)."""

import json
import os

import paramiko
import pytest

from linux_motd.config import _from_mapping
from linux_motd.errors import ConfigError, HostError
from linux_motd.planner import load_asset
from linux_motd.ssh_exec import Connection, Result

STATIC = "/etc/motd.d/50-linux-motd"
RENDER = "/usr/local/sbin/linux-motd-render"
PROFILE = "/etc/profile.d/zz-linux-motd.sh"


def test_push_then_remove_leaves_the_host_as_it_was(fleet):
    hosts = fleet("a")
    before = hosts["a"].tree()
    assert hosts.run("push", "--yes") == 0
    assert hosts["a"].path(RENDER).exists()
    assert hosts["a"].path("timer-enabled").exists()
    assert hosts.run("remove", "--yes") == 0
    assert hosts["a"].tree() == before
    assert not hosts["a"].path("timer-enabled").exists()


def test_second_push_and_verify_find_nothing_to_do(fleet):
    hosts = fleet("a")
    assert hosts.run("push", "--yes") == 0
    after = hosts["a"].tree()
    assert after[str(hosts["a"].path(STATIC))][1].startswith("banner")
    assert hosts.run("push", "--yes") == 0
    assert hosts["a"].tree() == after
    assert len(os.listdir(hosts["a"].path("/var/backups/linux-motd"))) == 1


def test_verify_reports_no_drift_after_push(fleet, capsys):
    hosts = fleet("a")
    hosts.run("push", "--yes")
    capsys.readouterr()
    hosts.run("verify")
    assert "modify" not in capsys.readouterr().out


def test_remove_works_after_more_pushes_than_kept_backups(fleet):
    hosts = fleet("a")
    before = hosts["a"].tree()
    for i in range(8):
        assert hosts.run("push", "--yes", template=f"motd {i}\n",
                         config="safety: {keep_backups: 3}\n") == 0
    assert len(os.listdir(hosts["a"].path("/var/backups/linux-motd"))) == 3
    assert hosts.run("remove", "--yes") == 0
    assert hosts["a"].tree() == before


def test_remove_when_an_old_version_pruned_the_first_backup(fleet):
    hosts = fleet("a")
    before = hosts["a"].tree()
    hosts.run("push", "--yes", template="one\n")
    hosts.run("push", "--yes", template="two\n")
    backups = hosts["a"].path("/var/backups/linux-motd")
    first = sorted(os.listdir(backups))[0]
    (backups / first).rename(hosts["a"].root / "gone")
    assert hosts.run("remove", "--yes") == 0
    assert hosts["a"].tree() == before


def test_rollback_to_an_earlier_install_keeps_the_timer(fleet):
    hosts = fleet("a")
    hosts.run("push", "--yes", template="one\n")
    first = hosts["a"].path(RENDER).read_text()
    hosts.run("push", "--yes", template="two\n")
    assert hosts.run("rollback", "--yes") == 0
    assert hosts["a"].path(RENDER).read_text() == first
    assert hosts["a"].path("timer-enabled").exists()


def test_rollback_of_the_first_install_disables_the_timer(fleet):
    hosts = fleet("a")
    before = hosts["a"].tree()
    hosts.run("push", "--yes")
    assert hosts.run("rollback", "--yes") == 0
    assert hosts["a"].tree() == before
    assert not hosts["a"].path("timer-enabled").exists()


@pytest.mark.parametrize("command", ["rollback", "remove"])
@pytest.mark.parametrize("extra", [[], ["--yes"]])
def test_dry_run_changes_nothing(fleet, command, extra):
    hosts = fleet("a")
    hosts.run("push", "--yes")
    before = hosts["a"].tree()
    assert hosts.run(command, "--dry-run", *extra) == 0
    assert hosts["a"].tree() == before


@pytest.mark.parametrize("command", ["push", "rollback", "remove"])
def test_without_a_terminal_and_yes_the_run_is_aborted(fleet, monkeypatch, command):
    hosts = fleet("a", "b")
    if command != "push":
        hosts.run("push", "--yes")
    before = hosts["a"].tree(), hosts["b"].tree()
    monkeypatch.setattr("sys.stdin.isatty", lambda: False, raising=False)
    assert hosts.run(command) == 4
    assert (hosts["a"].tree(), hosts["b"].tree()) == before


def test_rollback_without_backups_fails(fleet):
    assert fleet("a").run("rollback", "--yes") == 1


@pytest.mark.parametrize("command", ["plan", "push", "verify"])
def test_blocked_host_is_a_failure(fleet, command):
    hosts = fleet("a", motd_d=False)
    assert hosts.run(command, "--yes", config="install: {hook: pam}\n") == 1


# -- symlinks ---------------------------------------------------------------


def landscape(host):
    """Ubuntu ships 50-landscape-sysinfo as a symlink into /usr/share."""
    target = host.root / "share-landscape"
    target.write_text("#!/bin/sh\n")
    target.chmod(0o755)
    link = host.path("/etc/update-motd.d/50-landscape-sysinfo")
    link.symlink_to(target)
    return target, link


@pytest.mark.parametrize("command", ["rollback", "remove"])
def test_symlinked_distro_script_gets_its_own_mode_back(fleet, command):
    hosts = fleet("a", update_motd=True)
    target, link = landscape(hosts["a"])
    assert hosts.run("push", "--yes") == 0
    assert oct(target.stat().st_mode)[-3:] == "644"
    assert hosts.run(command, "--yes") == 0
    assert oct(target.stat().st_mode)[-3:] == "755"
    assert link.is_symlink()


def test_link_mode_in_an_old_manifest_is_not_applied(fleet):
    hosts = fleet("a", update_motd=True)
    target, link = landscape(hosts["a"])
    hosts.run("push", "--yes")
    (manifest,) = hosts["a"].path("/var/backups/linux-motd").glob("*/manifest.json")
    data = json.loads(manifest.read_text())
    for entry in data["files"]:
        del entry["link"]
        if entry["path"].endswith("sysinfo"):
            entry["mode"] = "777"
    data["distro_script_modes"] = dict.fromkeys(data["distro_script_modes"], "777")
    manifest.write_text(json.dumps(data))
    assert hosts.run("rollback", "--yes") == 0
    assert oct(target.stat().st_mode)[-3:] == "755"


# -- hook modes -------------------------------------------------------------


def test_default_install_has_one_banner_mechanism(fleet):
    hosts = fleet("a")
    hosts.run("push", "--yes")
    assert hosts["a"].path(STATIC).exists()
    assert not hosts["a"].path(PROFILE).exists()


def test_push_removes_the_hook_of_the_previous_mode(fleet):
    hosts = fleet("a")
    hosts.run("push", "--yes", config="install: {hook: both}\n")
    assert hosts["a"].path(PROFILE).exists()
    assert hosts.run("push", "--yes") == 0
    assert not hosts["a"].path(PROFILE).exists()
    assert hosts["a"].path(STATIC).exists()
    assert hosts.run("rollback", "--yes") == 0
    assert hosts["a"].path(PROFILE).exists()


def test_existing_etc_motd_is_shown_as_modified(fleet, capsys):
    # The refresh timer would overwrite it, so the plan has to say so.
    hosts = fleet("a", motd_d=False)
    hosts["a"].path("/etc/motd").write_text("by hand\n")
    hosts.run("plan", config="install: {hook: both}\n")
    line = next(x for x in capsys.readouterr().out.splitlines() if "/etc/motd " in x)
    assert "modify" in line


# -- preview and fields -----------------------------------------------------


def test_preview_prints_the_banner(fleet, capsys):
    assert fleet("a").run("preview", template="hello {{ os.arch }}\n") == 0
    assert "hello " + os.uname().machine in capsys.readouterr().out


def test_preview_reports_a_failing_renderer(fleet, monkeypatch):
    monkeypatch.setattr("linux_motd.planner.compile_shell", lambda _t: "exit 3\n")
    assert fleet("a").run("preview") == 1


def test_disabled_fields_are_blank(fleet, capsys):
    hosts = fleet("a")
    hosts.run("preview", template="<{{ os.kernel }}|{{ os.arch }}|{{ sys.uptime }}>\n",
              config="fields: {kernel: false, uptime: false}\n")
    assert f"<|{os.uname().machine}|>" in capsys.readouterr().out


def test_every_toggle_has_an_effect():
    from linux_motd.config import DEFAULT_FIELDS, TOGGLED_FIELDS
    from linux_motd.fields import REGISTRY

    assert set(TOGGLED_FIELDS) == set(DEFAULT_FIELDS) - {"extra_mounts"}
    for names in TOGGLED_FIELDS.values():
        assert set(names) <= set(REGISTRY)


def test_quoted_false_is_rejected():
    with pytest.raises(ConfigError):
        _from_mapping({"fields": {"kernel": "false"}})


# -- failures ---------------------------------------------------------------


@pytest.mark.parametrize("exc", [paramiko.SSHException("gone"), EOFError(), RuntimeError("x")])
def test_one_broken_host_does_not_end_the_run(fleet, tmp_path, exc):
    hosts = fleet("a", "b", "c")
    hosts["b"].failures["chmod 0755"] = exc
    report = tmp_path / "run.json"
    assert hosts.run("push", "--yes", "--json", str(report)) == 1
    status = {h["host"]: h["status"] for h in json.loads(report.read_text())["hosts"]}
    assert status == {"a": "changed", "b": "failed", "c": "changed"}


@pytest.mark.parametrize("exc", [paramiko.SSHException("gone"), EOFError()])
def test_dropped_sftp_is_a_host_error(fleet, exc):
    host = fleet("a")["a"]
    host.failures["<sftp>"] = exc
    with pytest.raises(HostError):
        host.sudo_script("true")


class Scripted(Connection):
    """Answers every command with one canned result."""

    def __init__(self, result, **kw):
        super().__init__("web01", **kw)
        self.result = result

    def run(self, command, **_kw):
        if command.endswith("|| true"):
            return self.result
        return Result(0, "0\n", "")

    def _upload(self, *_a, **_kw):
        pass


def test_failed_stat_and_read_are_not_an_absent_file():
    class Broken(Scripted):
        def run(self, command, **_kw):
            return self.result

    for result in (Result(1, "", "sudo: ldap unavailable"), Result(0, "", "")):
        with pytest.raises(HostError):
            Broken(result, sudo_method="none").stat_file("/etc/issue")
    with pytest.raises(HostError):
        Broken(Result(1, "", "sudo: ldap unavailable")).read_file("/etc/issue")


def test_missing_and_dangling_paths(fleet):
    host = fleet("a")["a"]
    assert host.read_file("/etc/issue") is None
    assert host.stat_file("/etc/issue") is None
    host.path("/etc/issue").symlink_to("/nowhere")
    assert host.stat_file("/etc/issue")["link"] == "1"


def test_requiretty_only_matters_when_sudo_refuses():
    Scripted(Result(0, "Defaults for deploy: !requiretty\n(ALL) NOPASSWD: ALL", "")).check_sudo()
    with pytest.raises(HostError, match="requires a tty"):
        Scripted(Result(0, "sudo: sorry, you must have a tty to run sudo", "")).check_sudo()


def test_login_path_never_asks_the_resolver():
    code = [x for x in load_asset("render_prelude.sh").splitlines()
            if not x.lstrip().startswith("#")]
    assert not any("hostname -f" in line for line in code)
    assert "hostname -f" in load_asset("refresh.sh")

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


# -- what the inventory may put into a script that root runs -----------------


@pytest.mark.parametrize("block", [
    "motd: {fields: {extra_mounts: [\"/srv'; id; '\"]}}",
    "motd: {fields: {thresholds: {disk_pct: \"85'; id; '\"}}}",
    "motd: {fields: {thresholds: {'x;id': 1}}}",
    "motd: {hooks: pam}",
    "motd: {hook: magic}",
    'become_user: "root id; id"',
])
def test_bad_inventory_values_stop_before_any_contact(fleet, block):
    hosts = fleet("a")
    assert hosts.run("push", "--yes", inventory=block) == 2
    assert hosts["a"].commands == []


def test_only_used_vars_reach_the_host(fleet):
    hosts = fleet("a")
    block = "vars: {token: s3cret, owner_team: \"it's $(id) ours\", 'x=1;id;y': a, 7: b}"
    assert hosts.run("push", "--yes", inventory=block,
                     template="{{ meta.owner_team }}\n") == 0
    body = hosts["a"].path(RENDER).read_text()
    assert "s3cret" not in body and "x=1" not in body.lower()
    assert "it'\\''s $(id) ours" in body


def test_template_errors_stop_before_any_contact(fleet):
    hosts = fleet("a")
    assert hosts.run("push", "--yes", template="{{ host.nonsense }}") == 2
    assert hosts["a"].commands == []


@pytest.mark.parametrize("command", ["rollback", "remove", "status"])
def test_a_broken_template_does_not_stop_the_way_back(fleet, command):
    hosts = fleet("a")
    before = hosts["a"].tree()
    hosts.run("push", "--yes")
    assert hosts.run(command, "--yes", template="{{ host.nonsense }}") == 0
    if command != "status":
        assert hosts["a"].tree() == before


@pytest.mark.parametrize("extra", [["--concurrency", "0"], ["--timeout", "0"],
                                   ["--json", "/no/such/dir/x"], ["--generation", "../../x"]])
def test_bad_arguments_stop_before_any_contact(fleet, extra):
    hosts = fleet("a")
    assert hosts.run("push", "--yes", *extra) == 2
    assert hosts["a"].commands == []


def test_colour_of_the_config_is_kept(fleet):
    hosts = fleet("a")
    hosts.run("push", "--yes", config="render: {color: never}\n", color=None)
    assert "LM_COLOR='never'" in hosts["a"].path(RENDER).read_text()


# -- drift ------------------------------------------------------------------


def test_verify_fails_and_push_repairs_a_wrong_mode(fleet, capsys):
    hosts = fleet("a")
    hosts.run("push", "--yes")
    assert hosts.run("verify") == 0
    hosts["a"].path(RENDER).chmod(0o644)
    capsys.readouterr()
    assert hosts.run("verify") == 1
    assert "mode is 644, should be 755" in capsys.readouterr().out
    assert hosts.run("push", "--yes") == 0
    assert oct(hosts["a"].path(RENDER).stat().st_mode)[-3:] == "755"


def test_push_starts_a_stopped_timer(fleet):
    hosts = fleet("a")
    hosts.run("push", "--yes")
    hosts["a"].path("timer-enabled").unlink()
    assert hosts.run("verify") == 1
    assert hosts.run("push", "--yes") == 0
    assert hosts["a"].path("timer-enabled").exists()
    assert hosts.run("verify") == 0


# -- schedulers -------------------------------------------------------------

CRON = "/etc/cron.d/linux-motd"
TIMER = "/etc/systemd/system/linux-motd-refresh.timer"


def test_changing_the_scheduler_leaves_one(fleet):
    hosts = fleet("a")
    host = hosts["a"]
    before = host.tree()
    hosts.run("push", "--yes")
    assert hosts.run("push", "--yes", config="install: {scheduler: cron}\n") == 0
    assert host.path(CRON).exists() and not host.path(TIMER).exists()
    assert not host.path("timer-enabled").exists()
    assert hosts.run("rollback", "--yes") == 0
    assert host.path(TIMER).exists() and host.path("timer-enabled").exists()
    assert not host.path(CRON).exists()
    assert hosts.run("remove", "--yes") == 0
    assert host.tree() == before


def test_cron_file(fleet):
    hosts = fleet("a", "b")
    config = "install: {scheduler: cron, refresh_interval: 2h, stale_after: 5h%s}\n"
    hosts.run("push", "--yes", config=config % "")
    lines = {n: hosts[n].path(CRON).read_text().splitlines()[-1] for n in hosts}
    assert "PATH=/usr/sbin:/usr/bin:/sbin:/bin" in hosts["a"].path(CRON).read_text()
    assert all(x.startswith("0 */2 * * * root sleep ") and "RANDOM" not in x
               for x in lines.values())
    assert lines["a"] != lines["b"]
    hosts.run("push", "--yes", config=config % ", refresh_splay: 0")
    assert "sleep" not in hosts["a"].path(CRON).read_text()


# -- remove, rollback and what they leave ------------------------------------


def test_nothing_of_the_cache_stays(fleet):
    for command in ("rollback", "remove"):
        hosts = fleet(command)
        hosts.run("push", "--yes")
        assert hosts[command].path("/var/cache/linux-motd/facts.env").exists()
        hosts.run(command, "--yes")
        assert not hosts[command].path("/var/cache/linux-motd").exists()


def test_remove_keeps_files_of_others_in_the_cache_directory(fleet):
    hosts = fleet("a")
    hosts.run("push", "--yes")
    other = hosts["a"].path("/var/cache/linux-motd/notes")
    other.write_text("mine")
    assert hosts.run("remove", "--yes") == 0
    assert other.read_text() == "mine"
    assert not (other.parent / "facts.env").exists()


def test_remove_covers_what_later_pushes_touched(fleet):
    hosts = fleet("a")
    issue = hosts["a"].path("/etc/issue")
    issue.write_text("\\S\n")
    before = hosts["a"].tree()
    hosts.run("push", "--yes")
    hosts.run("push", "--yes", "--enable-issue")
    assert "managed block" in issue.read_text()
    for i in range(6):  # pruning must not lose the only copy of /etc/issue
        hosts.run("push", "--yes", "--enable-issue", template=f"{i}\n",
                  config="safety: {keep_backups: 2}\n")
    assert hosts.run("remove", "--yes") == 0
    assert hosts["a"].tree() == before


def test_a_second_installation_has_its_own_baseline(fleet):
    hosts = fleet("a")
    issue = hosts["a"].path("/etc/issue")
    issue.write_text("\\S\n")
    hosts.run("push", "--yes", "--enable-issue")
    assert hosts.run("remove", "--yes") == 0
    issue.write_text("Kernel \\r on an \\m\n")
    hosts.run("push", "--yes", "--enable-issue")
    assert hosts.run("remove", "--yes") == 0
    assert issue.read_text() == "Kernel \\r on an \\m\n"
    assert all(n.startswith("removed-")
               for n in os.listdir(hosts["a"].path("/var/backups/linux-motd")))


def test_package_updates_of_a_disabled_script_survive(fleet):
    hosts = fleet("a", update_motd=True)
    script = hosts["a"].path("/etc/update-motd.d/10-custom")
    script.write_text("old\n")
    script.chmod(0o750)
    hosts.run("push", "--yes")
    assert oct(script.stat().st_mode)[-3:] == "640"
    script.write_text("new\n")
    assert hosts.run("remove", "--yes") == 0
    assert script.read_text() == "new\n"
    assert oct(script.stat().st_mode)[-3:] == "750"


def test_distro_modes_can_be_left_alone_on_remove(fleet):
    hosts = fleet("a", update_motd=True)
    script = hosts["a"].path("/etc/update-motd.d/10-custom")
    script.write_text("x\n")
    script.chmod(0o755)
    hosts.run("push", "--yes")
    hosts.run("remove", "--yes", config="safety: {restore_distro_modes_on_remove: false}\n")
    assert oct(script.stat().st_mode)[-3:] == "644"


def test_own_hook_under_another_name_stays_enabled(fleet):
    hosts = fleet("a", update_motd=True)
    config = "install: {update_motd_name: 80-banner}\n"
    hosts.run("push", "--yes", config=config)
    hosts.run("push", "--yes", config=config, template="two\n")
    mode = hosts["a"].path("/etc/update-motd.d/80-banner").stat().st_mode
    assert oct(mode)[-3:] == "755"


def test_etc_motd_gets_its_own_text_back_after_a_mode_change(fleet):
    hosts = fleet("a", motd_d=False)
    motd = hosts["a"].path("/etc/motd")
    motd.write_text("by hand\n")
    hosts.run("push", "--yes", config="install: {hook: both}\n")
    assert motd.read_text().startswith("banner")
    assert hosts.run("push", "--yes", config="install: {hook: profile}\n") == 0
    assert motd.read_text() == "by hand\n"


# -- when a push fails --------------------------------------------------------


@pytest.mark.parametrize("exc, code", [(HostError("a", "disk full"), 5),
                                       (KeyboardInterrupt(), 5)])
def test_failure_and_ctrl_c_restore_the_host(fleet, exc, code, tmp_path):
    hosts = fleet("a", "b")
    before = [h.tree() for h in hosts.values()]
    hosts["a"].failures["<refresh>"] = exc
    report = tmp_path / "r.json"
    assert hosts.run("push", "--yes", "--json", str(report)) == code
    assert hosts["a"].tree() == before[0]
    status = [h["status"] for h in json.loads(report.read_text())["hosts"]]
    if isinstance(exc, KeyboardInterrupt):
        assert status == ["rolled_back", "skipped"]
        assert hosts["b"].tree() == before[1]
    else:
        assert status == ["rolled_back", "changed"]


def test_a_renderer_that_fails_is_rolled_back(fleet, monkeypatch, capsys):
    hosts = fleet("a")
    before = hosts["a"].tree()
    monkeypatch.setattr("linux_motd.planner.compile_shell", lambda _t: "if true; then\nfi\n")
    assert hosts.run("push", "--yes") == 5
    assert hosts["a"].tree() == before
    assert "does not render" in capsys.readouterr().out


def test_unhashed_file_is_not_verified(fleet):
    hosts = fleet("a")
    stub = hosts["a"].root / "bin" / "sha256sum"
    stub.write_text("#!/bin/sh\nexit 1\n")
    stub.chmod(0o755)
    assert hosts.run("push", "--yes") == 5
    assert not hosts["a"].path(RENDER).exists()


def test_nothing_stays_staged(fleet):
    hosts = fleet("a")
    hosts.run("push", "--yes")
    assert os.listdir(hosts["a"].root / "tmp") == []
    hosts["a"].failures["chmod 755"] = HostError("a", "x")
    hosts.run("push", "--yes", template="two\n")
    assert os.listdir(hosts["a"].root / "tmp") == []


# -- pre-auth banner --------------------------------------------------------


def issue_run(hosts, *extra, text="CORP\\\\helpdesk\n", config=""):
    (hosts.tmp / "issue.tmpl").write_text(text)
    return hosts.run("push", "--enable-issue", "--issue-template",
                     str(hosts.tmp / "issue.tmpl"), *extra, config=config)


def test_only_getty_gets_doubled_backslashes(fleet):
    hosts = fleet("a")
    config = "issue: {required_phrases: ['CORP\\helpdesk']}\n"
    assert issue_run(hosts, "--yes", text="CORP\\helpdesk\n", config=config) == 0
    assert "CORP\\\\helpdesk" in hosts["a"].path("/etc/issue").read_text()
    assert "CORP\\helpdesk" in hosts["a"].path("/etc/issue.net").read_text()
    assert "linux-motd" not in hosts["a"].path("/etc/issue.net").read_text()


@pytest.mark.parametrize("manage, mode", [("false", "600"), ("true", "644")])
def test_issue_mode_belongs_to_linux_harden(fleet, manage, mode):
    hosts = fleet("a")
    issue = hosts["a"].path("/etc/issue")
    issue.write_text("\\S\n")
    issue.chmod(0o600)
    assert issue_run(hosts, "--yes", config=f"issue: {{manage_mode: {manage}}}\n") == 0
    assert oct(issue.stat().st_mode)[-3:] == mode


def test_adoption_keeps_every_byte(fleet):
    hosts = fleet("a")
    issue = hosts["a"].path("/etc/issue")
    issue.write_bytes(b"Dostop dovoljen \xb9efom.\r\n")
    assert issue_run(hosts, "--yes") == 0
    assert issue.read_bytes() == b"Dostop dovoljen \xb9efom.\r\n"
    assert issue_run(hosts, "--yes", "--adopt") == 0
    assert issue.read_bytes().endswith(b"managed block\nDostop dovoljen \xb9efom.\r\n")
    assert issue_run(hosts, "--yes", text="new\n") == 0
    assert issue.read_bytes().endswith(b"Dostop dovoljen \xb9efom.\r\n")


def test_adopt_asks_for_each_host(fleet, monkeypatch, capsys):
    hosts = fleet("a", "b")
    for host in hosts.values():
        host.path("/etc/issue").write_text("written by hand\n")
    answers = iter(["y", "a", "n"])  # adopt on a, apply to all, do not adopt on b
    monkeypatch.setattr("sys.stdin.isatty", lambda: True, raising=False)
    monkeypatch.setattr("builtins.input", lambda _q: next(answers))
    assert issue_run(hosts, "--adopt") == 0
    assert "managed block" in hosts["a"].path("/etc/issue").read_text()
    assert hosts["b"].path("/etc/issue").read_text() == "written by hand\n"
    assert "managed block" in hosts["b"].path("/etc/issue.net").read_text()


def test_plan_shows_diffs(fleet, capsys):
    hosts = fleet("a")
    hosts.run("push", "--yes", template="one\n")
    capsys.readouterr()
    hosts.run("plan", template="two\n")
    out = capsys.readouterr().out
    assert "-printf 'one\\n'" in out and "+printf 'two\\n'" in out


def test_builtin_templates_are_used_without_a_file(fleet, monkeypatch, tmp_path):
    hosts = fleet("a")
    monkeypatch.chdir(hosts["a"].root)
    assert hosts.run("push", "--yes", "--enable-issue", template=None) == 0
    assert "Authorised use only" in hosts["a"].path("/etc/issue").read_text()
    assert "Uptime" in hosts["a"].path(RENDER).read_text()


def test_missing_template_that_was_named_is_an_error(fleet):
    assert fleet("a").run("push", "--yes", "-t", "/nowhere.tmpl") == 2

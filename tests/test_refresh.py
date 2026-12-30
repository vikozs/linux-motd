"""The refresh script, run under a real shell with stub package managers."""

import os
import re
import subprocess

import pytest
from test_render_shell import SH, requires_sh

from linux_motd.planner import load_asset

pytestmark = requires_sh


class Refresh:
    def __init__(self, tmp_path):
        self.root = tmp_path
        self.bin = tmp_path / "bin"
        self.bin.mkdir()
        self.values = {
            "CACHE_DIR": str(tmp_path / "cache"), "CACHE_VERSION": "1", "STATIC_TARGET": "",
            "RENDER_PATH": str(tmp_path / "render"), "EXTRA_MOUNTS": "",
            "AUDIT_RESULT": str(tmp_path / "audit.json"),
            "HARDEN_RESULT": str(tmp_path / "harden.json"),
        }

    def stub(self, name, body):
        (self.bin / name).write_text(f"#!/bin/sh\n{body}\n")
        (self.bin / name).chmod(0o755)

    def run(self, distro="rocky"):
        (self.root / "os-release").write_text(f'ID="{distro}"\n')
        text = load_asset("refresh.sh").replace("/etc/os-release", str(self.root / "os-release"))
        text = re.sub(r"@([A-Z_]+)@", lambda m: self.values.get(m[1], "x"), text)
        env = {**os.environ, "PATH": f"{self.bin}:{os.environ['PATH']}"}
        self.proc = subprocess.run([SH], input=text, capture_output=True, text=True, env=env,
                                   timeout=60)
        cache = self.root / "cache" / "facts.env"
        lines = cache.read_text().splitlines() if cache.exists() else []
        return dict(line.split("=", 1) for line in lines)


@pytest.fixture
def refresh(tmp_path):
    return Refresh(tmp_path)


DNF = """case "$*" in
    *check-update*) printf '%s\\n' '' 'a.x86_64 1 base' 'b.x86_64 2 base' \\
        'Obsoleting Packages' 'c.x86_64 3 base' 'd.x86_64 1 @base'; exit 100 ;;
    *updateinfo*) echo 'RHSA-1 Important/Sec. a'; exit 0 ;;
esac"""


def test_obsoleted_packages_are_not_counted(refresh):
    refresh.stub("dnf", DNF)
    facts = refresh.run()
    assert (facts["LM_PKG_UPDATES"], facts["LM_PKG_SECURITY"]) == ("2", "1")


@pytest.mark.parametrize("distro, tool", [("rocky", "dnf"), ("debian", "apt-get"),
                                          ("sles", "zypper")])
def test_failed_query_is_not_zero_updates(refresh, distro, tool):
    refresh.stub(tool, "exit 1")
    facts = refresh.run(distro)
    assert "LM_CACHE_WRITTEN" in facts
    assert "LM_PKG_UPDATES" not in facts and "LM_PKG_SECURITY" not in facts


@pytest.mark.parametrize("distro, tool", [("rocky", "dnf"), ("debian", "apt-get"),
                                          ("sles", "zypper")])
def test_up_to_date_is_zero(refresh, distro, tool):
    refresh.stub(tool, "exit 0")
    facts = refresh.run(distro)
    assert (facts["LM_PKG_UPDATES"], facts["LM_PKG_SECURITY"]) == ("0", "0")


@pytest.mark.parametrize("text", [
    '{"profile":"cis-l1","pass":10,"fail":2}',
    '{\n  "fail": 2,\n  "pass" : 10,\n  "profile": "cis-l1"\n}\n',
])
def test_audit_result_in_any_layout(refresh, text):
    (refresh.root / "audit.json").write_text(text)
    facts = refresh.run("other")
    assert facts["LM_AUDIT_PASS"] == "10" and facts["LM_AUDIT_FAIL"] == "2"
    assert facts["LM_AUDIT_PROFILE"] == "'cis-l1'"


def static(refresh, body):
    folder = refresh.root / "motd.d"
    folder.mkdir()
    refresh.values["STATIC_TARGET"] = str(folder / "50-linux-motd")
    (refresh.root / "render").write_text(f"#!/bin/sh\n{body}\n")
    (refresh.root / "render").chmod(0o755)
    return folder


def test_no_half_written_banner_in_motd_d(refresh):
    folder = static(refresh, f"ls -A '{refresh.root}/motd.d' > '{refresh.root}/seen'; echo hello")
    refresh.run()
    assert refresh.proc.returncode == 0
    assert (refresh.root / "seen").read_text() == ""
    assert [p.name for p in folder.iterdir()] == ["50-linux-motd"]
    assert (folder / "50-linux-motd").read_text() == "hello\n"


def test_failing_renderer_is_an_error_and_keeps_the_old_banner(refresh):
    folder = static(refresh, "echo half; exit 1")
    (folder / "50-linux-motd").write_text("old\n")
    refresh.run()
    assert refresh.proc.returncode == 1
    assert (folder / "50-linux-motd").read_text() == "old\n"
    assert not list(refresh.root.glob(".linux-motd*"))


# -- extra mounts, refresh and renderer together ------------------------------


def render(refresh, mounts, proc_mounts, df="exit 9"):
    """The renderer with a stub df, so a call that would hang is seen."""
    (refresh.root / "mounts").write_text(proc_mounts)
    refresh.stub("df", df)
    text = load_asset("render_prelude.sh").replace("/proc/mounts", str(refresh.root / "mounts"))
    values = {**refresh.values, "EXTRA_MOUNTS": mounts, "THRESHOLDS": "", "META": "",
              "MAX_RENDER_MS": "0", "STALE_AFTER": "7200", "COLOR": "never", "MARKERS": "1"}
    text = re.sub(r"@([A-Z_]+)@", lambda m: values.get(m[1], "x"), text)
    env = {**os.environ, "PATH": f"{refresh.bin}:{os.environ['PATH']}", "LINUX_MOTD_STATIC": "1"}
    proc = subprocess.run([SH], input=text + '\nprintf "%s" "$LM_DISK_MOUNTS"\n', env=env,
                          capture_output=True, text=True, timeout=60)
    return proc.stdout.splitlines()


def test_network_mount_is_never_touched_at_login(refresh):
    calls = refresh.root / "calls"
    df = (f'echo "$*" >> {calls}\necho header\n'
          'echo "server:/x 4194304 1048576 3145728 25% /mnt/nfs"')
    refresh.stub("df", df)
    refresh.values["EXTRA_MOUNTS"] = "/mnt/nfs /usr"
    assert refresh.run("other")["LM_DISK_MOUNT"].endswith("|1048576|4194304|25")
    calls.unlink()
    lines = render(refresh, "/mnt/nfs/data /mnt/nfs /usr",
                   "/dev/a / ext4 rw 0 0\nserver:/x /mnt/nfs nfs4 rw 0 0\n", df)
    assert lines == ["/mnt/nfs|1.00G|4.00G|25", "/usr|1.00G|4.00G|25"]
    assert "/mnt/nfs" not in calls.read_text()


def test_unusable_cache_entry_is_skipped(refresh):
    (refresh.root / "cache").mkdir()
    (refresh.root / "cache" / "facts.env").write_text(
        "LM_CACHE_VERSION=1\nLM_DISK_MOUNT=/mnt/a|$(id)|2|3\nLM_DISK_MOUNT=/mnt/b|5\n")
    assert render(refresh, "/mnt/a /mnt/b /mnt/c", "s:/ /mnt nfs rw 0 0\n") == []

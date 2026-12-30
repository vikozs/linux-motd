"""A fake host: a directory standing in for /, driven by the real shell commands.

Every command the tool would send over SSH runs in a local shell with /etc, /var
and /usr/local/sbin redirected into a temporary directory. Nothing outside it is
written, and the behaviour under test is that of real cp, stat, chmod and mv.
"""

import grp
import os
import pwd
import re
import shutil
import subprocess

import pytest

from linux_motd import cli
from linux_motd.ssh_exec import Connection, Result

SYSTEMCTL = """#!/bin/sh
state="$FAKE_ROOT/timer-enabled"
unit="$FAKE_ROOT/etc/systemd/system/linux-motd-refresh.timer"
case "$1" in
    enable) [ -e "$unit" ] || exit 1; touch "$state" ;;
    restart) [ -e "$state" ] || exit 1 ;;
    disable) [ -e "$unit" ] || exit 1; rm -f "$state" ;;
    is-enabled) [ -e "$state" ] && echo enabled || echo disabled ;;
    is-active) [ -e "$state" ] && echo active || echo inactive ;;
esac
"""


class FakeClient:
    def close(self):
        pass


class FakeSFTP:
    def __init__(self, host):
        self.host = host

    def open(self, path, mode):
        self.host.fail_if("<sftp>")
        assert mode == "wx"
        # Whoever can enter the directory could hold the file open while it is filled.
        assert os.stat(os.path.dirname(path)).st_mode & 0o777 == 0o700
        return open(path, "xb")

    def mkdir(self, path, mode):
        self.host.fail_if("<sftp>")
        os.mkdir(path, mode)

    def rmdir(self, path):
        os.rmdir(path)

    def chmod(self, path, mode):
        os.chmod(path, mode)

    def remove(self, path):
        os.remove(path)

    def close(self):
        pass


class FakeHost(Connection):
    """Connection whose transport is a local shell."""

    def __init__(self, name, root):
        staged = root / "tmp"
        for directory in ("tmp", "bin", "etc/systemd/system", "var/backups", "var/cache",
                          "usr/local/sbin"):
            (root / directory).mkdir(parents=True)
        super().__init__(name, sudo_method="none", staged_dir=str(staged))
        self.root = root
        self.failures = {}
        self.commands = []
        stub = root / "bin" / "systemctl"
        stub.write_text(SYSTEMCTL)
        stub.chmod(0o755)

    # -- transport ---------------------------------------------------------

    def connect(self):
        self._client = FakeClient()

    def close(self):
        super().close()

    def stat_file(self, path):
        # The files belong to whoever runs the tests, who stands in for root.
        info = super().stat_file(path)
        me = f"{pwd.getpwuid(os.getuid()).pw_name}:{grp.getgrgid(os.getgid()).gr_name}"
        if info and info["owner"] == me:
            info["owner"] = "root:root"
        return info

    @property
    def sftp(self):
        return FakeSFTP(self)

    def fail_if(self, text):
        for needle, exc in self.failures.items():
            if needle in text:
                raise exc

    def _map(self, text):
        root = str(self.root)
        return re.sub(r"(?<![\w./-])/(etc|var|usr/local/sbin)(?=/)", root + r"/\1", text)

    def run(self, command, *, stdin_data="", timeout=None):
        self.fail_if(command)
        self.commands.append(command)
        script = re.fullmatch(r"sh (\S+\.sh)", command)
        if script:
            with open(script.group(1), encoding="utf-8") as handle:
                body = self._map(handle.read())
            with open(script.group(1), "w", encoding="utf-8") as handle:
                handle.write(body)
        elif command.startswith("'/usr/local/sbin/linux-motd-refresh'"):
            self.fail_if("<refresh>")
            self.refresh()
            return Result(0, "", "")
        env = {**os.environ, "FAKE_ROOT": str(self.root),
               "PATH": f"{self.root}/bin:{os.environ['PATH']}"}
        proc = subprocess.run(["sh", "-c", self._map(command)], capture_output=True,
                              input=stdin_data.encode(), env=env, timeout=60)
        return Result(proc.returncode, proc.stdout.decode("utf-8", "surrogateescape"),
                      proc.stderr.decode("utf-8", "replace"))

    def refresh(self):
        """What the timer does, reduced to the file it leaves behind."""
        installed = self.path("/usr/local/sbin/linux-motd-refresh").read_text()
        target = re.search(r"^STATIC_TARGET='(.*)'$", installed, re.M).group(1)
        if target:
            self.path(target).write_text(f"banner {len(self.commands)}\n")
        cache = self.path("/var/cache/linux-motd")
        cache.mkdir(parents=True, exist_ok=True)
        (cache / "facts.env").write_text("LM_CACHE_VERSION=1\n")

    # -- test helpers ------------------------------------------------------

    def path(self, path):
        return self.root / path.lstrip("/")

    def tree(self):
        """Everything the operator would notice, path to (mode, content)."""
        found = {}
        for base in ("etc", "usr"):
            for current, _dirs, names in os.walk(self.root / base):
                for name in names:
                    full = os.path.join(current, name)
                    if os.path.islink(full):
                        found[full] = ("link", os.readlink(full))
                    else:
                        with open(full, encoding="utf-8") as handle:
                            content = handle.read()
                        found[full] = (oct(os.stat(full).st_mode)[-3:], content)
        return found


@pytest.fixture
def fleet(tmp_path, monkeypatch):
    """Factory: fleet("a", "b") gives fake hosts and a run(*argv) for the CLI."""
    if shutil.which("sh") is None:
        pytest.skip("no POSIX shell available")

    class Fleet(dict):
        def run(self, *argv, template="motd: {{ host.short }} {{ sys.users }}\n", config="",
                inventory="", color="never"):
            """inventory: one line of YAML added to the defaults of every host."""
            defaults = f"defaults:\n  {inventory}\n" if inventory else ""
            (tmp_path / "inventory.yaml").write_text(
                f"version: 1\n{defaults}hosts:\n" + "".join(f"  - host: {n}\n" for n in self))
            more = []
            if template is not None:
                (tmp_path / "motd.tmpl").write_text(template)
                more += ["-t", str(tmp_path / "motd.tmpl")]
            if color:
                more += ["--color", color]
            (tmp_path / "config.yaml").write_text("version: 1\n" + config)
            return cli.main(["-i", str(tmp_path / "inventory.yaml"),
                             "-c", str(tmp_path / "config.yaml"), *more, *argv])

    def build(*names, motd_d=True, update_motd=False):
        hosts = Fleet()
        hosts.tmp = tmp_path
        for name in names:
            host = FakeHost(name, tmp_path / name)
            host.path("/etc/os-release").write_text('ID="rocky"\nVERSION_ID="9.4"\n')
            if motd_d:
                host.path("/etc/motd.d").mkdir()
            if update_motd:
                host.path("/etc/update-motd.d").mkdir()
            hosts[name] = host
        monkeypatch.setattr(cli, "connection_from_host", lambda h, **_kw: hosts[h.name])
        return hosts

    # Two pushes within one second would otherwise share a generation.
    ticks = iter(range(1000))
    monkeypatch.setattr("linux_motd.backup.generation_id",
                        lambda: f"2026-01-01T{next(ticks):06d}Z")
    # detect() must not see the systemd of the machine running the tests.
    from linux_motd import detect
    monkeypatch.setattr(detect, "DETECT_SCRIPT", detect.DETECT_SCRIPT.replace(
        "/run/systemd/system", str(tmp_path)))
    return build

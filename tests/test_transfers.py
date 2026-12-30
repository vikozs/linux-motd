"""Real scp, sftp and rsync through a private sshd whose shell reads the hook.

The remote bash sources the hook for every command, as if it had been copied into
~/.bashrc, which is stricter than a real profile.d. Skipped where the programs are missing; CI has them.
"""

import getpass
import os
import shutil
import socket
import subprocess
import time

import pytest

from linux_motd.planner import load_asset

SSHD = shutil.which("sshd") or (os.path.exists("/usr/sbin/sshd") and "/usr/sbin/sshd")
MISSING = [t for t in ("scp", "sftp", "rsync", "ssh-keygen", "bash") if not shutil.which(t)]
if not SSHD:
    MISSING.append("sshd")
if MISSING and os.environ.get("LINUX_MOTD_REQUIRE_SSHD"):
    raise RuntimeError(f"these programs are missing: {MISSING}")
pytestmark = pytest.mark.skipif(bool(MISSING), reason=f"missing: {', '.join(MISSING)}")


@pytest.fixture
def sshd(tmp_path):
    for name in ("host", "user"):
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", tmp_path / name],
                       check=True)
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    server = next((p for p in ("/usr/lib/openssh/sftp-server",
                               "/usr/libexec/openssh/sftp-server",
                               "/usr/lib/ssh/sftp-server") if os.path.exists(p)), None)
    if os.getuid() == 0:
        os.makedirs("/run/sshd", exist_ok=True)
    (tmp_path / "config").write_text(
        f"Port {port}\nListenAddress 127.0.0.1\nHostKey {tmp_path}/host\nUsePAM no\n"
        f"AuthorizedKeysFile {tmp_path}/user.pub\nStrictModes no\nPidFile none\n"
        f"PermitRootLogin yes\nSetEnv HOME={tmp_path} BASH_ENV={tmp_path}/.bashrc\nSubsystem sftp {server}\n")
    log = open(tmp_path / "log", "w")
    daemon = subprocess.Popen([SSHD, "-D", "-e", "-f", tmp_path / "config"], stderr=log)
    options = ["-i", str(tmp_path / "user"), "-o", "StrictHostKeyChecking=no", "-o",
               "UserKnownHostsFile=/dev/null", "-o", "BatchMode=yes", "-o", "LogLevel=ERROR",
               "-F", "/dev/null"]
    for _ in range(100):
        try:
            socket.create_connection(("127.0.0.1", port), 1).close()
            break
        except OSError:
            time.sleep(0.05)
    yield tmp_path, port, options
    daemon.terminate()
    daemon.wait()
    log.close()


def transfers(sshd):
    """Which of the programs delivered the file unchanged."""
    root, port, options = sshd
    source = root / "source"
    source.write_bytes(os.urandom(100_000))
    where = f"{getpass.getuser()}@127.0.0.1"
    legacy = subprocess.run(["scp", "-O"], capture_output=True, text=True).stderr
    old = [] if "unknown option" in legacy or "illegal option" in legacy else ["-O"]
    commands = {
        "scp": ["scp", *old, "-P", str(port), *options, f"{where}:{source}", root / "scp"],
        "sftp": ["sftp", "-P", str(port), *options, f"{where}:{source}", root / "sftp"],
        "rsync": ["rsync", "-e", " ".join(["ssh", "-p", str(port), *options]),
                  f"{where}:{source}", root / "rsync"],
    }
    good = set()
    for name, command in commands.items():
        subprocess.run(command, capture_output=True, timeout=30)
        if (root / name).exists() and (root / name).read_bytes() == source.read_bytes():
            good.add(name)
    return good


def test_transfers_work_with_the_hook(sshd):
    hook = load_asset("profile_hook.sh").replace("@RENDER_PATH@", "/bin/date")
    (sshd[0] / ".bashrc").write_text(hook)
    assert transfers(sshd) == {"scp", "sftp", "rsync"}, (sshd[0] / "log").read_text()


def test_transfers_break_without_the_guards(sshd):
    # Proves that the test above would notice.
    (sshd[0] / ".bashrc").write_text("echo banner\n")
    assert not transfers(sshd) & {"scp", "rsync"}

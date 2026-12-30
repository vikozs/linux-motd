"""SSH transport and privilege escalation.

Carried over from linux-audit. The important parts are not the happy path:

  - `sudo -S` reads the password from stdin. `bash -s` reads the script from
    stdin. They cannot share it. So scripts are staged to a mode-0600 temp file
    over SFTP and executed by path, with only the password on stdin.
  - Passwords travel via stdin. Never argv, because /proc is world-readable and
    `ps` will show it to every user on the box.
  - Staged files are removed in a finally block, so a crash does not leave a
    script behind in /tmp.
  - requiretty and !visiblepw in sudoers are detected and reported, rather than
    hanging until the timeout.
"""

from __future__ import annotations

import os
import posixpath
import secrets
import stat
import threading
from dataclasses import dataclass
from typing import Optional

from .errors import HostError, SudoError

try:
    import paramiko
except ImportError as exc:  # pragma: no cover - packaging guard
    raise ImportError(
        "paramiko is required. pip install paramiko"
    ) from exc


# What paramiko raises when a session dies under it. EOFError is not an OSError,
# and neither is SSHException, so each has to be named.
TRANSPORT_ERRORS = (paramiko.SSHException, EOFError, OSError)


@dataclass
class Result:
    rc: int
    stdout: str
    stderr: str

    @property
    def ok(self) -> bool:
        return self.rc == 0

    def require(self, what: str, host: str) -> Result:
        if not self.ok:
            detail = (self.stderr or self.stdout).strip().splitlines()
            tail = detail[-1] if detail else f"exit {self.rc}"
            raise HostError(host, f"{what}: {tail}")
        return self


class Connection:
    """One SSH session per host, reused for every step of the run."""

    def __init__(
        self,
        host: str,
        *,
        user: Optional[str] = None,
        port: int = 22,
        password: Optional[str] = None,
        key_filename: Optional[str] = None,
        sudo_password: Optional[str] = None,
        sudo_method: str = "sudo",
        become_user: str = "root",
        timeout: int = 30,
        keepalive: int = 15,
        known_hosts: str = "strict",
        staged_dir: str = "/tmp",
    ):
        self.host = host
        self.user = user
        self.port = port
        self._password = password
        self._key_filename = key_filename
        self._sudo_password = sudo_password
        self.sudo_method = sudo_method
        self.become_user = become_user
        self.timeout = timeout
        self.keepalive = keepalive
        self.known_hosts = known_hosts
        self.staged_dir = staged_dir

        self._client: Optional[paramiko.SSHClient] = None
        self._sftp = None
        self._lock = threading.Lock()
        self._sudo_checked = False

    # -- lifecycle ---------------------------------------------------------

    def connect(self) -> None:
        client = paramiko.SSHClient()
        if self.known_hosts == "ignore":
            client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        else:
            try:
                client.load_system_host_keys()
            except OSError:
                pass
            if self.known_hosts == "accept-new":
                client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
            else:
                client.set_missing_host_key_policy(paramiko.RejectPolicy())

        try:
            client.connect(
                hostname=self.host,
                port=self.port,
                username=self.user,
                password=self._password,
                key_filename=self._key_filename,
                timeout=self.timeout,
                banner_timeout=self.timeout,
                auth_timeout=self.timeout,
                allow_agent=self._password is None,
                look_for_keys=self._password is None,
            )
        except paramiko.AuthenticationException as exc:
            raise HostError(self.host, f"authentication failed: {exc}") from exc
        except paramiko.SSHException as exc:
            raise HostError(self.host, f"ssh error: {exc}") from exc
        except (EOFError, OSError) as exc:
            raise HostError(self.host, f"unreachable: {_reason(exc)}") from exc

        transport = client.get_transport()
        if transport is not None and self.keepalive:
            transport.set_keepalive(self.keepalive)
        self._client = client

    def close(self) -> None:
        if self._sftp is not None:
            try:
                self._sftp.close()
            except Exception:  # noqa: BLE001 - closing must never raise
                pass
            self._sftp = None
        if self._client is not None:
            try:
                self._client.close()
            except Exception:  # noqa: BLE001
                pass
            self._client = None

    def __enter__(self) -> Connection:
        self.connect()
        return self

    def __exit__(self, *exc_info) -> None:
        self.close()

    # -- plumbing ----------------------------------------------------------

    @property
    def sftp(self):
        if self._sftp is None:
            if self._client is None:
                raise HostError(self.host, "not connected")
            try:
                self._sftp = self._client.open_sftp()
            except TRANSPORT_ERRORS as exc:
                raise HostError(self.host, f"cannot open sftp: {_reason(exc)}") from exc
        return self._sftp

    def run(self, command: str, *, stdin_data: str = "", timeout: Optional[int] = None) -> Result:
        """Run an unprivileged command."""
        if self._client is None:
            raise HostError(self.host, "not connected")
        timeout = timeout or self.timeout
        try:
            stdin, stdout, stderr = self._client.exec_command(
                command, timeout=timeout, get_pty=False
            )
            if stdin_data:
                stdin.write(stdin_data)
                stdin.flush()
            stdin.channel.shutdown_write()
            out = stdout.read().decode("utf-8", "replace")
            err = stderr.read().decode("utf-8", "replace")
            rc = stdout.channel.recv_exit_status()
        except paramiko.SSHException as exc:
            raise HostError(self.host, f"command failed: {exc}") from exc
        except (EOFError, OSError) as exc:
            raise HostError(self.host, f"connection lost: {_reason(exc)}") from exc
        return Result(rc=rc, stdout=out, stderr=err)

    # -- privileged execution ---------------------------------------------

    def check_sudo(self) -> None:
        """Confirm escalation works, and fail fast with a usable reason if not."""
        if self._sudo_checked or self.sudo_method == "none":
            self._sudo_checked = True
            return

        probe = self.run("sudo -n -l 2>&1 || true")
        combined = probe.stdout + probe.stderr
        # Only the actual refusal counts. The listing also prints the Defaults
        # line, where "!requiretty" means the opposite.
        if "you must have a tty" in combined.lower():
            raise SudoError(
                self.host,
                "sudo requires a tty (requiretty in sudoers). Non-interactive "
                "escalation cannot work until that is removed for this account.",
            )

        result = self.sudo("id -u")
        if not result.ok:
            detail = (result.stderr or result.stdout).strip().splitlines()
            tail = detail[-1] if detail else f"exit {result.rc}"
            if "incorrect password" in tail.lower() or "try again" in tail.lower():
                raise SudoError(self.host, "sudo password rejected")
            raise SudoError(self.host, f"cannot escalate: {tail}")
        if result.stdout.strip() != "0":
            raise SudoError(
                self.host, f"escalated to uid {result.stdout.strip()!r}, expected 0"
            )
        self._sudo_checked = True

    def sudo(self, command: str, *, timeout: Optional[int] = None) -> Result:
        """Run a short command with escalation.

        The command is passed to `sh -c` by argument, not stdin, so stdin stays
        free for the password.
        """
        if self.sudo_method == "none":
            return self.run(command, timeout=timeout)

        quoted = _shell_quote(command)
        if self.sudo_method == "doas":
            wrapped = f"doas -n -u {self.become_user} sh -c {quoted}"
            return self.run(wrapped, timeout=timeout)

        wrapped = f"sudo -S -p '' -u {self.become_user} sh -c {quoted}"
        stdin_data = (self._sudo_password + "\n") if self._sudo_password else ""
        return self.run(wrapped, stdin_data=stdin_data, timeout=timeout)

    def sudo_script(
        self, script: str, *, timeout: Optional[int] = None, keep: bool = False
    ) -> Result:
        """Stage a script over SFTP and execute it with escalation.

        This is the two round trip pattern. Do not be tempted to replace it with
        `sudo bash -s` and a heredoc: sudo wants stdin for the password and bash
        wants it for the script, and the collision produces failures that look
        like an authentication problem.
        """
        remote = posixpath.join(
            self.staged_dir, f".linux-motd-{secrets.token_hex(8)}.sh"
        )
        try:
            self._upload(remote, script, mode=0o600)
            result = self.sudo(f"sh {remote}", timeout=timeout)
            return result
        finally:
            if not keep:
                self._discard(remote)

    def _discard(self, remote: str) -> None:
        """Remove a staged file. Never raises: it must not mask the real error."""
        try:
            self.sftp.remove(remote)
        except (HostError, *TRANSPORT_ERRORS):
            # Best effort as the invoking user; fall back to escalation.
            try:
                self.sudo(f"rm -f {remote}")
            except HostError:
                pass

    def _upload(self, remote_path: str, content: str, mode: int = 0o600) -> None:
        try:
            with self.sftp.open(remote_path, "w") as handle:
                handle.write(content)
            self.sftp.chmod(remote_path, mode)
        except TRANSPORT_ERRORS as exc:
            raise HostError(
                self.host, f"cannot stage file at {remote_path}: {_reason(exc)}"
            ) from exc

    # -- file helpers ------------------------------------------------------

    def read_file(self, path: str) -> Optional[str]:
        """Read a file with escalation. None only when it does not exist.

        A failed read raises. Treating it as an absent file would make an
        existing file look free to overwrite.
        """
        quoted = _shell_quote(path)
        result = self.sudo(f"[ -e {quoted} ] || exit {_ABSENT}; cat {quoted}")
        if result.rc == _ABSENT:
            return None
        result.require(f"read {path}", self.host)
        return result.stdout

    def stat_file(self, path: str) -> Optional[dict]:
        """Return mode, owner, size, sha256 and SELinux context.

        None only when the host said the path is absent. A failed command raises:
        a backup that records an existing file as absent makes rollback delete it.
        """
        script = _STAT_SCRIPT.replace("@PATH@", _shell_quote(path))
        result = self.sudo_script(script)
        result.require(f"stat {path}", self.host)
        info = {}
        for line in result.stdout.strip().splitlines():
            key, _, value = line.partition("=")
            info[key.strip()] = value.strip()
        if info.get("exists") == "0":
            return None
        if info.get("exists") != "1":
            raise HostError(self.host, f"stat {path}: no usable answer")
        return info

    def write_file(
        self,
        path: str,
        content: str,
        *,
        mode: int = 0o644,
        owner: str = "root:root",
        selinux: bool = True,
    ) -> None:
        """Stage, set metadata, then move into place.

        Never writes a partial file to a live path, and always runs restorecon:
        a file moved from /tmp inherits user_tmp_t and pam will ignore it while
        the tool cheerfully reports success.
        """
        staged = posixpath.join(self.staged_dir, f".linux-motd-w-{secrets.token_hex(8)}")
        self._upload(staged, content, mode=0o600)
        script = (
            _WRITE_SCRIPT.replace("@STAGED@", _shell_quote(staged))
            .replace("@TARGET@", _shell_quote(path))
            .replace("@MODE@", oct(mode)[2:])
            .replace("@OWNER@", _shell_quote(owner))
            .replace("@SELINUX@", "1" if selinux else "0")
        )
        result = self.sudo_script(script)
        if not result.ok:
            self.sudo(f"rm -f {staged}")
            raise HostError(
                self.host,
                f"write to {path} failed: {(result.stderr or result.stdout).strip()}",
            )


# Exit code of our own "path is absent" answer; sudo, sh and cat do not use it.
_ABSENT = 66


def _reason(exc: BaseException) -> str:
    return str(exc) or type(exc).__name__


def _shell_quote(value: str) -> str:
    return "'" + value.replace("'", "'\\''") + "'"


_STAT_SCRIPT = """
set -u
p=@PATH@
if [ ! -e "$p" ] && [ ! -L "$p" ]; then
  echo "exists=0"
  exit 0
fi
echo "exists=1"
if [ -L "$p" ]; then echo "link=1"; else echo "link=0"; fi
# stat -L: a symlink's own mode is always 777, and chmod would apply it to the
# file the link points at.
echo "mode=$(stat -L -c '%a' "$p" 2>/dev/null || echo '')"
echo "owner=$(stat -c '%U:%G' "$p" 2>/dev/null || echo '')"
echo "size=$(stat -c '%s' "$p" 2>/dev/null || echo '')"
if [ -f "$p" ]; then
  echo "sha256=$(sha256sum "$p" 2>/dev/null | cut -d' ' -f1)"
else
  echo "sha256="
fi
if command -v getenforce >/dev/null 2>&1 && [ "$(getenforce)" != "Disabled" ]; then
  echo "selinux=$(stat -c '%C' "$p" 2>/dev/null || echo '')"
else
  echo "selinux="
fi
if [ -x "$p" ]; then echo "executable=1"; else echo "executable=0"; fi
"""

_WRITE_SCRIPT = """
set -u
staged=@STAGED@
target=@TARGET@
dir=$(dirname "$target")
[ -d "$dir" ] || mkdir -p "$dir" || exit 1

# Move within the same filesystem so the rename is atomic. If the staged file
# is on another filesystem, copy into the target directory first.
tmp="$dir/.linux-motd.tmp.$$"
cp "$staged" "$tmp" || exit 1
rm -f "$staged"
chmod @MODE@ "$tmp" || exit 1
chown @OWNER@ "$tmp" 2>/dev/null || true
mv -f "$tmp" "$target" || exit 1

if [ "@SELINUX@" = "1" ]; then
  if command -v getenforce >/dev/null 2>&1 && [ "$(getenforce)" != "Disabled" ]; then
    command -v restorecon >/dev/null 2>&1 && restorecon -F "$target" 2>/dev/null || true
  fi
fi
exit 0
"""


def connection_from_host(host, *, password=None, sudo_password=None, cfg=None) -> Connection:
    """Build a Connection from a ResolvedHost plus runtime credentials."""
    staged_dir = cfg.sudo.staged_dir if cfg else "/tmp"
    known_hosts = cfg.ssh.known_hosts if cfg else "strict"
    keepalive = cfg.ssh.keepalive if cfg else 15
    method = host.sudo_method if host.sudo else "none"

    identity = host.identity_file
    if identity:
        identity = os.path.expanduser(identity)

    if host.sudo_password == "same":
        effective_sudo = sudo_password or password
    elif host.sudo_password == "none":
        effective_sudo = None
    else:
        effective_sudo = sudo_password

    return Connection(
        host.name,
        user=host.user,
        port=host.port,
        password=password if host.auth == "password" else None,
        key_filename=identity,
        sudo_password=effective_sudo,
        sudo_method=method,
        become_user=host.become_user,
        timeout=host.connect_timeout,
        keepalive=keepalive,
        known_hosts=known_hosts,
        staged_dir=staged_dir,
    )


def secure_local_mode(path: str) -> None:  # pragma: no cover - filesystem dependent
    """Tighten permissions on a locally written artifact that may hold hostnames."""
    try:
        os.chmod(path, stat.S_IRUSR | stat.S_IWUSR)
    except OSError:
        pass

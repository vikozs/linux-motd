"""SSH transport and privilege escalation.

Carried over from linux-audit. The important parts are not the happy path:

  - `sudo -S` reads the password from stdin. `bash -s` reads the script from
    stdin. They cannot share it. So scripts are staged to a mode-0600 temp file
    over SFTP and executed by path, with only the password on stdin.
  - Passwords travel via stdin. Never argv, because /proc is world-readable and
    `ps` will show it to every user on the box.
  - Staged files live in a private directory, mode 0700 from the moment it exists.
    Root runs what is in them, so nobody else may ever hold one open.
  - They are removed in a finally block, so a crash does not leave a script
    behind in /tmp.
  - requiretty and !visiblepw in sudoers are detected and reported, rather than
    hanging until the timeout.
"""

from __future__ import annotations

import os
import posixpath
import secrets
import threading
import time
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


_known_hosts_lock = threading.Lock()


class _RememberNewKey(paramiko.MissingHostKeyPolicy):
    """accept-new: trust a key once and write it down, so a changed one is refused.

    Appends a line. Letting paramiko save the file would drop comments and entries
    it does not understand.
    """

    def __init__(self, path: str):
        self.path = path

    def missing_host_key(self, client, hostname, key):
        entry = paramiko.hostkeys.HostKeyEntry([hostname], key).to_line()
        with _known_hosts_lock:
            os.makedirs(os.path.dirname(self.path), mode=0o700, exist_ok=True)
            fd = os.open(self.path, os.O_RDWR | os.O_CREAT | os.O_APPEND, 0o600)
            with os.fdopen(fd, "a+b") as handle:
                handle.seek(0, os.SEEK_END)
                if handle.tell():
                    handle.seek(-1, os.SEEK_END)
                    if handle.read(1) != b"\n":
                        handle.write(b"\n")
                handle.write(entry.encode("ascii"))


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
        connect_retries: int = 0,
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
        self.connect_retries = connect_retries
        self._private_dir: Optional[str] = None

        self._client: Optional[paramiko.SSHClient] = None
        self._sftp = None
        self._lock = threading.Lock()
        self._sudo_checked = False

    # -- lifecycle ---------------------------------------------------------

    def connect(self) -> None:
        for attempt in range(self.connect_retries + 1):
            client = self._new_client()
            try:
                self._open(client)
                break
            except paramiko.AuthenticationException as exc:
                client.close()
                raise HostError(self.host, f"authentication failed: {exc}") from exc
            except paramiko.BadHostKeyException as exc:
                client.close()
                raise HostError(
                    self.host,
                    "the host key has CHANGED since it was recorded in known_hosts. "
                    "Refusing to send credentials.",
                ) from exc
            except TRANSPORT_ERRORS as exc:
                client.close()
                # An unknown key stays unknown; anything else may be a hiccup.
                if attempt == self.connect_retries or "known_hosts" in str(exc):
                    what = "ssh error" if isinstance(exc, paramiko.SSHException) else "unreachable"
                    raise HostError(self.host, f"{what}: {_reason(exc)}") from exc
                time.sleep(2**attempt)

        transport = client.get_transport()
        if transport is not None and self.keepalive:
            transport.set_keepalive(self.keepalive)
        self._client = client

    def _new_client(self) -> paramiko.SSHClient:
        client = paramiko.SSHClient()
        if self.known_hosts == "ignore":
            client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
            return client
        try:
            client.load_system_host_keys()
        except OSError:
            pass
        client.set_missing_host_key_policy(
            _RememberNewKey(os.path.expanduser("~/.ssh/known_hosts"))
            if self.known_hosts == "accept-new"
            else paramiko.RejectPolicy()
        )
        return client

    def _open(self, client: paramiko.SSHClient) -> None:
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

    def close(self) -> None:
        if self._private_dir and self._client is not None:
            try:
                self.sftp.rmdir(self._private_dir)
            except (HostError, *TRANSPORT_ERRORS):
                pass
        self._private_dir = None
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
            # surrogateescape: a file in another encoding survives a round trip.
            out = stdout.read().decode("utf-8", "surrogateescape")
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
            wrapped = f"doas -n -u {_shell_quote(self.become_user)} sh -c {quoted}"
            return self.run(wrapped, timeout=timeout)

        wrapped = f"sudo -S -p '' -u {_shell_quote(self.become_user)} sh -c {quoted}"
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
        remote = self._staged_name(".sh")
        try:
            self._upload(remote, script)
            return self.sudo(f"sh {remote}", timeout=timeout)
        finally:
            if not keep:
                self._discard(remote)

    def _staged_name(self, suffix: str = "") -> str:
        """A fresh path in this session's private directory, which it creates."""
        if self._private_dir is None:
            path = posixpath.join(self.staged_dir, f".linux-motd-{secrets.token_hex(8)}")
            try:
                # Private from the start, and an error if the name is taken.
                self.sftp.mkdir(path, 0o700)
            except TRANSPORT_ERRORS as exc:
                raise HostError(
                    self.host, f"cannot create {path}: {_reason(exc)}"
                ) from exc
            self._private_dir = path
        return posixpath.join(self._private_dir, secrets.token_hex(8) + suffix)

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

    def _upload(self, remote_path: str, content: str) -> None:
        try:
            with self.sftp.open(remote_path, "wx") as handle:
                self.sftp.chmod(remote_path, 0o600)
                handle.write(encode(content))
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
        staged = self._staged_name()
        script = (
            _WRITE_SCRIPT.replace("@STAGED@", _shell_quote(staged))
            .replace("@TARGET@", _shell_quote(path))
            .replace("@MODE@", oct(mode)[2:])
            .replace("@OWNER@", _shell_quote(owner))
            .replace("@SELINUX@", "1" if selinux else "0")
        )
        try:
            self._upload(staged, content)
            result = self.sudo_script(script)
        finally:
            self._discard(staged)
        if not result.ok:
            raise HostError(
                self.host,
                f"write to {path} failed: {(result.stderr or result.stdout).strip()}",
            )


# Exit code of our own "path is absent" answer; sudo, sh and cat do not use it.
_ABSENT = 66


def encode(text: str) -> bytes:
    """The bytes that belong to text read from a host, whatever its encoding."""
    return text.encode("utf-8", "surrogateescape")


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

# Copy next to the target first, so the rename is atomic. Except in motd.d: pam
# shows every file in there, a half-written one too.
case "$dir" in */motd.d) dir=${dir%/*} ;; esac
tmp="$dir/.linux-motd.tmp.$$"
trap 'rm -f "$tmp"' EXIT
( umask 077; cp "$staged" "$tmp" ) || exit 1
chown @OWNER@ "$tmp" 2>/dev/null || true
chmod @MODE@ "$tmp" || exit 1
mv -f "$tmp" "$target" || exit 1

if [ "@SELINUX@" = "1" ]; then
  if command -v getenforce >/dev/null 2>&1 && [ "$(getenforce)" != "Disabled" ]; then
    command -v restorecon >/dev/null 2>&1 && restorecon -F "$target" 2>/dev/null || true
  fi
fi
exit 0
"""


def connection_from_host(
    host, *, password=None, sudo_password=None, cfg=None, timeout=None, force_password=False
) -> Connection:
    """Build a Connection from a ResolvedHost plus runtime credentials.

    timeout and force_password come from the command line and win over the inventory.
    """
    staged_dir = cfg.sudo.staged_dir if cfg else "/tmp"
    known_hosts = cfg.ssh.known_hosts if cfg else "strict"
    keepalive = cfg.ssh.keepalive if cfg else 15
    method, wait = host.sudo_method, host.connect_timeout
    if cfg:
        # The configuration fills in what the inventory leaves open.
        if host.source_of("sudo_method") is None:
            method = cfg.sudo.method
        if host.source_of("connect_timeout") is None:
            wait = cfg.ssh.timeout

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
        password=password if force_password or host.auth == "password" else None,
        key_filename=identity,
        sudo_password=effective_sudo,
        sudo_method=method if host.sudo else "none",
        become_user=host.become_user or "root",
        timeout=timeout or wait,
        keepalive=keepalive,
        known_hosts=known_hosts,
        staged_dir=staged_dir,
        connect_retries=cfg.ssh.connect_retries if cfg else 0,
    )

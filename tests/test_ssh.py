"""The transport against a small SSH server, and the pieces that need none."""

import socket
import threading

import paramiko
import pytest
from linux_fleet_common import parse_inventory

from linux_motd.config import _from_mapping
from linux_motd.errors import HostError
from linux_motd.ssh_exec import Connection, connection_from_host


class Door(paramiko.ServerInterface):
    def __init__(self, passwords):
        self.passwords = passwords

    def check_auth_password(self, _user, password):
        self.passwords.append(password)
        return paramiko.AUTH_SUCCESSFUL

    def get_allowed_auths(self, _user):
        return "password"


@pytest.fixture
def server():
    """server.key can be exchanged; server.passwords holds what clients sent."""
    class Server:
        key = paramiko.ECDSAKey.generate()
        passwords = []
        drop = 0

    state = Server()
    listener = socket.create_server(("127.0.0.1", 0))
    state.port = listener.getsockname()[1]
    transports = []

    def serve():
        while True:
            try:
                client, _ = listener.accept()
            except OSError:
                return
            if state.drop:
                state.drop -= 1
                client.close()
                continue
            transport = paramiko.Transport(client)
            transport.add_server_key(state.key)
            transports.append(transport)
            try:
                transport.start_server(server=Door(state.passwords), event=threading.Event())
            except (paramiko.SSHException, EOFError):
                pass

    threading.Thread(target=serve, daemon=True).start()
    yield state
    listener.close()
    for transport in transports:
        transport.close()


def connect(server, **kw):
    conn = Connection("127.0.0.1", user="u", port=server.port, password="pw", timeout=10, **kw)
    with conn:
        pass


@pytest.fixture
def known_hosts(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    return tmp_path / ".ssh" / "known_hosts"


def test_accept_new_remembers_and_then_refuses_another_key(server, known_hosts):
    known_hosts.parent.mkdir()
    known_hosts.write_text("# my own notes\nother ssh-ed25519 AAAA")
    connect(server, known_hosts="accept-new")
    text = known_hosts.read_text()
    assert text.startswith("# my own notes\nother ssh-ed25519 AAAA\n")
    assert f"[127.0.0.1]:{server.port} ecdsa-sha2-nistp256 " in text

    connect(server, known_hosts="accept-new")
    connect(server, known_hosts="strict")
    assert known_hosts.read_text() == text

    server.key = paramiko.ECDSAKey.generate()
    server.passwords.clear()
    with pytest.raises(HostError, match="CHANGED"):
        connect(server, known_hosts="accept-new")
    assert server.passwords == []


def test_strict_refuses_an_unknown_host_at_once(server, known_hosts, monkeypatch):
    monkeypatch.setattr("time.sleep", lambda _s: pytest.fail("retried"))
    with pytest.raises(HostError, match="known_hosts"):
        connect(server, connect_retries=2)
    assert server.passwords == []


def test_dropped_connection_is_tried_again(server, known_hosts, monkeypatch):
    waits = []
    monkeypatch.setattr("time.sleep", waits.append)
    server.drop = 1
    with pytest.raises(HostError):
        connect(server, known_hosts="ignore")
    server.drop = 2
    connect(server, known_hosts="ignore", connect_retries=2)
    assert waits == [1, 2]


# -- settings ----------------------------------------------------------------


def host(**spec):
    return parse_inventory({"version": 1, "hosts": [{"host": "a", **spec}]}).hosts[0]


def test_where_the_timeout_comes_from():
    cfg = _from_mapping({"ssh": {"timeout": 50}})
    assert connection_from_host(host(), cfg=cfg).timeout == 50
    assert connection_from_host(host(connect_timeout=7), cfg=cfg).timeout == 7
    assert connection_from_host(host(connect_timeout=7), cfg=cfg, timeout=90).timeout == 90


def test_sudo_method_of_the_config_applies_unless_the_inventory_has_one():
    cfg = _from_mapping({"sudo": {"method": "doas"}})
    assert connection_from_host(host(), cfg=cfg).sudo_method == "doas"
    assert connection_from_host(host(sudo_method="sudo"), cfg=cfg).sudo_method == "sudo"
    assert connection_from_host(host(sudo=False), cfg=cfg).sudo_method == "none"


def test_asked_password_is_used_for_every_host():
    assert connection_from_host(host(), password="pw")._password is None
    assert connection_from_host(host(), password="pw", force_password=True)._password == "pw"


@pytest.mark.parametrize("method", ["sudo", "doas"])
def test_become_user_is_quoted(method, monkeypatch):
    seen = []
    conn = Connection("a", sudo_method=method, become_user="x; id")
    monkeypatch.setattr(conn, "run", lambda command, **_kw: seen.append(command))
    conn.sudo("true")
    assert "-u 'x; id' sh" in seen[0]

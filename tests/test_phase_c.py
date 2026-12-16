"""Integration boundaries and fail-closed behavior in the final verification."""

import json
import secrets
import socket
import struct

import pytest

from modules import authentication as auth
from modules import key_management as keys
from network import handshake, protocol, server, server_identity


def test_single_deadline_for_header_and_body(monkeypatch):
    clock = iter([0, 0.25, 2])
    monkeypatch.setattr(protocol, "monotonic", lambda: next(clock))
    sender, receiver = socket.socketpair()
    with sender, receiver:
        receiver.settimeout(1)
        sender.sendall(struct.pack("!I", 2) + b"{}")
        with pytest.raises(TimeoutError, match="deadline"):
            protocol.receive_packet(receiver)
        assert receiver.gettimeout() == 1


def test_locked_password_work(monkeypatch):
    calls = []

    def derive(password, salt):
        calls.append(len(salt))
        return password.encode()

    monkeypatch.setattr(auth, "_derive_key", derive)
    monkeypatch.setattr(auth, "_store", auth._Store())
    auth.register_user("test", "temporary")
    for _ in range(5):
        assert not auth.login_user("test", "wrong")
    calls.clear()
    assert not auth.login_user("test", "temporary")
    assert not auth.login_user("unknown", "temporary")
    assert calls == [16, 16]


def test_ambiguous_keystore_rejected(tmp_path, monkeypatch):
    monkeypatch.setenv("SCS_KEYSTORE_DIR", str(tmp_path))
    password = secrets.token_hex(16)
    keys.save_key("test", keys.generate_session_key(), password)
    record = tmp_path / "test.json"
    original = record.read_text()
    # A shallow array always reaches the record type check, even on Python 3.11.
    for invalid in ['{"name":"other",' + original[1:], "[]", "[" * 1500 + "]" * 1500]:
        record.write_text(invalid)
        with pytest.raises(ValueError, match="corrupt"):
            keys.load_key("test", password)


def test_key_bound_before_import(monkeypatch):
    def unexpected(_):
        pytest.fail("Oversized data reached the RSA parser")

    monkeypatch.setattr(handshake.RSA, "import_key", unexpected)
    with pytest.raises(handshake.HandshakeError):
        handshake._validate_public_key(bytes(4097))


def test_identity_console_and_failed_start(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("SCS_KEYSTORE_DIR", str(tmp_path))
    secret = secrets.token_hex(16)
    monkeypatch.setattr(server_identity, "getpass", lambda _: secret)
    monkeypatch.setattr("builtins.input", lambda _: "2")
    assert server_identity.main() == 1
    assert not list(tmp_path.iterdir())
    _, public = server_identity.initialize_identity(secret)
    path = tmp_path / "server_identity.json"
    before = path.read_bytes()
    assert server_identity.main() == 0
    assert server.start_server(port=0, password=secret + "x") == 1
    assert path.read_bytes() == before
    output = capsys.readouterr().out
    assert server_identity.get_server_fingerprint(public) in output
    assert secret not in output and "PRIVATE KEY" not in output
    assert json.loads(before)["ciphertext"] not in output


def test_console_server_stops_on_ctrl_c(tmp_path, monkeypatch, capsys):
    """Without a stop event the accept loop must still poll so Ctrl+C works."""

    monkeypatch.setenv("SCS_KEYSTORE_DIR", str(tmp_path))
    secret = secrets.token_hex(16)
    server_identity.initialize_identity(secret)
    timeouts = []

    class Listener(socket.socket):
        def accept(self):
            timeouts.append(self.gettimeout())
            raise KeyboardInterrupt

    monkeypatch.setattr(server.socket, "socket", Listener)
    assert server.start_server(port=0, password=secret) == 0
    assert len(timeouts) == 1
    assert timeouts[0] is not None and 0 < timeouts[0] <= 0.5
    output = capsys.readouterr().out
    assert "Shutting down" in output
    assert "open session" not in output

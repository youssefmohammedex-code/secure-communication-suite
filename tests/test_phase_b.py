"""Exercise the real accept loop using only a temporary encrypted identity."""

import hashlib
import json
import secrets
import socket
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from queue import Queue
from threading import Event

import pytest

from modules import authentication, rsa_module
from network.client import ClientError, SecureClient
from network.protocol import receive_packet, send_packet
from network.server import start_server
from network.server_identity import (
    get_server_fingerprint,
    initialize_identity,
    load_identity,
)
from ui import cli
from ui.session import Controller

HOST = "127.0.0.1"


@pytest.fixture(scope="module")
def service(tmp_path_factory):
    directory = tmp_path_factory.mktemp("phase-b")
    with pytest.MonkeyPatch.context() as env:
        env.setenv("SCS_KEYSTORE_DIR", str(directory))
        password = secrets.token_hex(20)
        _, public = initialize_identity(password)
        pin = get_server_fingerprint(public)
        assert get_server_fingerprint(load_identity(password)[1]) == pin
        ready = Queue()
        stop = Event()
        with ThreadPoolExecutor(max_workers=1) as executor:
            task = executor.submit(start_server, HOST, 0, password,
                                   ready=ready.put, stop_event=stop)
            try:
                yield ready.get(timeout=15), pin
            finally:
                stop.set()
                assert task.result(timeout=15) == 0
        assert get_server_fingerprint(load_identity(password)[1]) == pin
        assert len(authentication._store.sessions) == 0
        assert len(authentication._store.challenges) == 0


@pytest.fixture(scope="module", autouse=True)
def isolated_accounts():
    authentication.reset_state()
    yield
    authentication.reset_state()


@contextmanager
def connection(service):
    port, pin = service
    client = SecureClient(pin)
    try:
        assert client.connect(HOST, port)
        client.sock.settimeout(5)
        yield client
    finally:
        client.disconnect()


def key_ids(client):
    channel = client.channel
    return {hashlib.sha256(key).digest() for key in (
        channel.send_aes_key, channel.receive_aes_key,
        channel.send_hmac_key, channel.receive_hmac_key,
    )}


def test_lifecycle(service):
    port, pin = service
    password = secrets.token_hex(12)
    with connection(service) as c:
        first = c.session_id
        keys = key_ids(c)
        assert len(keys) == 4
        assert c.register("student", password)
        assert c.authenticate("student", password)
        c.send_message("مرحبا")
        assert c.receive_message() == "Server received: مرحبا"
        assert c.disconnect()
        assert not c.authenticated
        assert c.connect(HOST, port, pin)
        assert first != c.session_id and keys.isdisjoint(key_ids(c))
        c.send_message("guest")
        with pytest.raises(ValueError, match="Authentication required"):
            c.receive_message()
        assert c.authenticate("student", password)
        assert c.logout()


def test_untrusted_and_plaintext(service):
    port, pin = service
    other = get_server_fingerprint(rsa_module.generate_key_pair()[1])
    assert other != pin
    with pytest.raises(ClientError):
        SecureClient(other).connect(HOST, port)
    with socket.create_connection((HOST, port), timeout=5) as sock:
        receive_packet(sock)
        send_packet(sock, {"type": "message", "message": "plain"})
        with pytest.raises(ConnectionError):
            receive_packet(sock)


@pytest.mark.parametrize("field", ["tag", "hmac", "ciphertext", "counter", "session_id", "replay"])
def test_protected_packet_rejection(service, field):
    with connection(service) as c:
        name = secrets.token_hex(10)
        assert c.register(name, name)
        assert c.authenticate(name, name)
        packet = c.channel.encrypt_message(json.dumps({"type": "message", "message": "once"}))
        if field == "replay":
            send_packet(c.sock, packet)
            assert c._receive_packet()["type"] == "response"
        elif field == "counter":
            packet[field] += 1
        else:
            value = packet[field]
            packet[field] = ("A" if value[0] != "A" else "B") + value[1:]
        send_packet(c.sock, packet)
        with pytest.raises(ConnectionError):
            receive_packet(c.sock)


@pytest.mark.parametrize("text", ['{"type":"login","type":"logout"}', '[', '[]'])
def test_invalid_request(service, text):
    with connection(service) as c:
        c.channel.send(text)
        with pytest.raises(ConnectionError):
            receive_packet(c.sock)


def test_two_clients_and_interruption(service):
    port, pin = service
    ui = Controller(host=HOST, port=port, fingerprint=pin)
    try:
        assert ui.connect().ok
        assert ui.register("first", "demo", "demo").ok
        assert ui.login_password("first", "demo").ok
        with connection(service) as second:
            assert second.register("second", "demo")
            assert second.authenticate("second", "demo")
            assert ui.send("first").ok
            assert ui.logout().ok
            assert not ui.send("guest").ok
            second.send_message("independent")
            assert second.receive_message() == "Server received: independent"
            assert ui.login_password("first", "demo").ok
            ui.client.sock.shutdown(socket.SHUT_RDWR)
            assert not ui.send("lost").ok
            assert not ui.logged_in and not ui.connected
            second._close()
    finally:
        ui.disconnect()


def test_cli_and_controller(service, monkeypatch, capsys):
    port, pin = service
    answers = iter(["1", "cli-user", "2", "cli-user", "from CLI", "/quit", "6"])
    password = secrets.token_hex(12)
    monkeypatch.setenv("SCS_SERVER_FINGERPRINT", pin)
    monkeypatch.setattr(cli, "_prompt", lambda _: next(answers))
    monkeypatch.setattr(cli, "_prompt_password", lambda *args: password)
    cli.run(HOST, port)
    output = capsys.readouterr().out
    assert "Server received: from CLI" in output and "Logged out" in output
    assert password not in output
    ui = Controller(host=HOST, port=port, fingerprint=pin)
    try:
        assert ui.connect().ok and not ui.logged_in
        assert ui.enroll_key("cli-user", password).ok
        assert ui.login_challenge("cli-user").ok
        assert ui.send("from GUI").message == "Server received: from GUI"
        assert ui.connect().ok and not ui.logged_in
    finally:
        ui.disconnect()


def test_simultaneous_failed_logins(service):
    with connection(service) as first:
        assert first.register("locked", "temporary")

        def failed_login(_):
            with connection(service) as client:
                return client.authenticate("locked", "incorrect")

        with ThreadPoolExecutor(max_workers=5) as pool:
            assert list(pool.map(failed_login, range(5))) == [False] * 5
        assert authentication.is_account_locked("locked")
        assert not first.authenticate("locked", "temporary")


def test_rsa_binding_and_expiry(service, monkeypatch):
    private, public = rsa_module.generate_key_pair()
    with connection(service) as first, connection(service) as second:
        assert first.register("rsa", "temporary")
        assert first.authenticate("rsa", "temporary")
        assert first.enroll_public_key(public)
        assert first.logout()
        signature = rsa_module.sign(first.request_challenge("rsa"), private)
        second.request_challenge("rsa")
        assert not second.respond_to_challenge(signature)
        assert first.respond_to_challenge(signature)
        assert first.logout()
        late = rsa_module.sign(first.request_challenge("rsa"), private)
        now = authentication._now()
        monkeypatch.setattr(authentication, "_now", lambda: now + 61)
        assert not first.respond_to_challenge(late)
        assert len(authentication._store.challenges) == 0


def test_expired_session(service, monkeypatch):
    with connection(service) as c:
        assert c.register("expiry", "temporary")
        assert c.authenticate("expiry", "temporary")
        now = authentication._now()
        monkeypatch.setattr(authentication, "_now", lambda: now + 3601)
        c.send_message("too late")
        with pytest.raises(ValueError, match="Authentication required"):
            c.receive_message()
        assert not c.authenticated


def test_rejected_pin_leaves_controller_offline(service):
    port, pin = service
    ui = Controller(host=HOST, port=port, fingerprint=pin)
    try:
        assert ui.connect().ok
        assert ui.register("pin", "temporary", "temporary").ok
        assert ui.login_password("pin", "temporary").ok
        ui.fingerprint = ("0" if pin[0] != "0" else "1") + pin[1:]
        assert not ui.connect().ok
        assert not ui.connected and not ui.logged_in
        assert not ui.register("offline", "demo", "demo").ok
    finally:
        ui.disconnect()


def test_real_window_and_worker_shutdown(service):
    import gc
    import time
    import tkinter as tk

    from ui.gui import App

    port, pin = service
    controller = Controller(host=HOST, port=port, fingerprint=pin)
    try:
        window = App(controller)
    except tk.TclError as error:
        if "display" in str(error).lower():
            pytest.skip("No Tk display available")
        raise
    window.withdraw()

    def wait_for_worker(window):
        deadline = time.monotonic() + 10
        while window._busy and time.monotonic() < deadline:
            window.update()
            time.sleep(0.01)
        assert not window._busy

    try:
        wait_for_worker(window)
        assert controller.connected and not controller.logged_in
        password = secrets.token_hex(12)
        window.reg_user.set("window")
        window.reg_pass.set(password)
        window.reg_confirm.set(password)
        window.do_register()
        wait_for_worker(window)
        window.login_pass.set(password)
        window.do_login_password()
        wait_for_worker(window)
        assert controller.logged_in
        assert not window.login_pass.get()
        window.chat_text.set("window echo")
        window.do_send()
        wait_for_worker(window)
        assert "Server received: window echo" in window.chat_log.get("1.0", "end")
        window.sign_out()
        wait_for_worker(window)
        assert not controller.logged_in
        assert "window echo" not in window.chat_log.get("1.0", "end")
        # Start a new handshake and close before the callback is processed.
        window.reconnect()
        assert window._busy
    finally:
        window._close()
        wait_for_worker(window)
        for name in ("login_user", "login_pass", "reg_user", "reg_pass",
                     "reg_confirm", "chat_text", "demo_text"):
            delattr(window, name)
        del window
        gc.collect()
    assert not controller.connected

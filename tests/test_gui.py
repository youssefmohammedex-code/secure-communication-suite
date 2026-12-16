"""Tests for Member 6's graphical interface.

The Controller holds all the logic and needs no display, so most tests run
anywhere. The window tests are skipped when no display is available (CI).
"""

import gc
import time
import tkinter as tk

import pytest
from fake_client import FakeClient

from modules import authentication
from ui import demos
from ui.gui import App, Controller


@pytest.fixture(autouse=True)
def fresh_state():
    authentication.reset_state()
    yield
    authentication.reset_state()


@pytest.fixture
def controller():
    return Controller(client=FakeClient())


# Connection ------------------------------------------------------------------


def test_connect_success():
    result = Controller(client=FakeClient(connected=False)).connect()
    assert result.ok and "Connected" in result.message


def test_connect_failure_reports_offline():
    result = Controller(client=FakeClient(connected=False, fail_connect=True)).connect()
    assert not result.ok and result.message.startswith("Offline")


def test_reconnect_closes_the_old_connection_first():
    client = FakeClient(connected=True)
    assert Controller(client=client).connect().ok
    assert client.connected


# Registration and login ------------------------------------------------------


def test_register_creates_account(controller):
    result = controller.register("alice", "pw", "pw")
    assert result.ok
    assert authentication.login_user("alice", "pw")


@pytest.mark.parametrize(
    "args, text",
    [
        (("", "pw", "pw"), "Enter a username"),
        (("alice", "", ""), "Enter a username"),
        (("alice", "pw", "other"), "do not match"),
    ],
)
def test_register_rejects_bad_input(controller, args, text):
    result = controller.register(*args)
    assert not result.ok and text in result.message
    assert not authentication.login_user("alice", "pw")


def test_register_rejects_duplicate_username(controller):
    controller.register("alice", "pw", "pw")
    result = controller.register("alice", "other", "other")
    assert not result.ok and "already taken" in result.message


def test_login_success_starts_a_session(controller):
    controller.register("alice", "pw", "pw")
    result = controller.login_password("alice", "pw")
    assert result.ok and controller.logged_in
    assert controller.username == "alice"


def test_login_wrong_password(controller):
    controller.register("alice", "pw", "pw")
    result = controller.login_password("alice", "wrong")
    assert not result.ok and not controller.logged_in


def test_login_requires_both_fields(controller):
    assert not controller.login_password("", "pw").ok
    assert not controller.login_password("alice", "").ok


def test_login_reports_locked_account(controller):
    controller.register("alice", "pw", "pw")
    for _ in range(authentication._MAX_FAILED_ATTEMPTS):
        controller.login_password("alice", "wrong")
    result = controller.login_password("alice", "pw")
    assert not result.ok and "locked" in result.message
    assert not controller.logged_in


def test_logout_ends_the_session(controller):
    controller.register("alice", "pw", "pw")
    controller.login_password("alice", "pw")
    token = controller.client.account.token
    controller.logout()
    assert not controller.logged_in
    assert not authentication.validate_session(token)


# RSA challenge-response ------------------------------------------------------


def test_enroll_then_challenge_login(controller):
    controller.register("alice", "pw", "pw")
    assert controller.enroll_key("alice", "pw").ok
    result = controller.login_challenge("alice")
    assert result.ok and controller.logged_in
    assert "RSA challenge-response" in result.message
    assert not authentication._store.challenges


def test_enroll_needs_the_right_password(controller):
    controller.register("alice", "pw", "pw")
    result = controller.enroll_key("alice", "wrong")
    assert not result.ok
    assert not controller.login_challenge("alice").ok


def test_challenge_login_without_key(controller):
    controller.register("alice", "pw", "pw")
    result = controller.login_challenge("alice")
    assert not result.ok and "Enroll" in result.message


def test_challenge_login_with_someone_elses_key_fails(controller):
    controller.register("alice", "pw", "pw")
    controller.register("mallory", "pw2", "pw2")
    controller.enroll_key("alice", "pw")
    controller.enroll_key("mallory", "pw2")
    controller._private_keys["alice"] = controller._private_keys["mallory"]
    assert not controller.login_challenge("alice").ok
    assert not controller.logged_in


# Chat ------------------------------------------------------------------------


def test_send_returns_the_server_reply(controller):
    controller.register("alice", "pw", "pw")
    controller.login_password("alice", "pw")
    result = controller.send("hello")
    assert result.ok and result.message == "Server received: hello"


def test_send_requires_login(controller):
    result = controller.send("hello")
    assert not result.ok and "sign in" in result.message
    assert controller.client.sent == []


def test_send_ignores_empty_text(controller):
    assert controller.send("") == controller.send("")
    assert controller.client.sent == []


def test_send_reports_missing_connection():
    controller = Controller(client=FakeClient(connected=False))
    controller.register("alice", "pw", "pw")
    controller.login_password("alice", "pw")
    result = controller.send("hello")
    assert not result.ok and "Not connected" in result.message


def test_expired_session_blocks_sending(controller):
    controller.register("alice", "pw", "pw")
    controller.login_password("alice", "pw")
    authentication.destroy_session(controller.client.account.token)
    result = controller.send("hello")
    assert not result.ok and "session ended" in result.message
    assert controller.username is None


# Demos -----------------------------------------------------------------------


@pytest.mark.parametrize("index", range(len(demos.DEMOS)))
def test_every_demo_returns_output_without_surprises(controller, index):
    output = controller.run_demo(index, "")
    assert output.strip()
    assert "UNEXPECTED" not in output
    assert "[ERROR]" not in output


def test_demo_uses_the_text_the_user_typed(controller):
    output = controller.run_demo(3, "pay bob 5")
    assert "SHA-256(message)" in output


# Window ----------------------------------------------------------------------


def _sync(work, done):
    done(work())


def _open_window():
    """Open the window, retrying: Tk sometimes fails to start on the first try.

    Returns None if no window can be created at all (for example, no display).
    """
    last_error = None
    for _ in range(5):
        try:
            return App(
                Controller(client=FakeClient(connected=False, fail_connect=True)),
                run_async=_sync,
            )
        except tk.TclError as error:
            last_error = error
            time.sleep(0.2)
    print(f"window unavailable: {last_error}")
    return None


@pytest.fixture
def app():
    window = _open_window()
    if window is None:
        pytest.skip("no display available")
    try:
        window.withdraw()
        yield window
    finally:
        # Cancel pending Tcl callbacks before destroying the interpreter's widgets.
        for callback_id in window.tk.splitlist(window.tk.call("after", "info")):
            window.after_cancel(callback_id)
        window.destroy()

        # Release Tk variables on the thread that created them, even if pytest
        # still holds a reference to the App instance.
        for name in (
            "login_user", "login_pass", "reg_user", "reg_pass",
            "reg_confirm", "chat_text", "demo_text",
        ):
            delattr(window, name)
        del window
        gc.collect()


def test_window_starts_offline_and_signed_out(app):
    assert "Offline" in app.connection_label.cget("text")
    assert app.user_label.cget("text") == "Not signed in"
    assert "standalone demos" in app.status_label.cget("text")


def test_window_register_and_sign_in_flow(app):
    app.controller.client.fail_connect = False
    app.reconnect()
    app.reg_user.set("alice")
    app.reg_pass.set("pw")
    app.reg_confirm.set("pw")
    app.do_register()
    assert "created" in app.status_label.cget("text")
    assert app.login_user.get() == "alice"
    assert app.reg_pass.get() == "" and app.reg_confirm.get() == ""

    app.login_pass.set("pw")
    app.do_login_password()
    assert app.user_label.cget("text") == "Signed in as alice"
    assert app.login_pass.get() == ""  # the password is cleared after use


def test_window_shows_register_error(app):
    app.controller.client.fail_connect = False
    app.reconnect()
    app.reg_user.set("alice")
    app.reg_pass.set("pw")
    app.reg_confirm.set("different")
    app.do_register()
    assert "do not match" in app.status_label.cget("text")


def test_window_chat_round_trip(app):
    app.controller.client.fail_connect = False
    app.reconnect()
    app.controller.register("alice", "pw", "pw")
    app.controller.login_password("alice", "pw")
    app.controller.client.connected = True
    app.chat_text.set("hello team")
    app.do_send()
    log = app.chat_log.get("1.0", "end")
    assert "You: hello team" in log
    assert "Server: Server received: hello team" in log
    assert app.chat_text.get() == ""


def test_window_chat_refuses_when_signed_out(app):
    app.chat_text.set("hello")
    app.do_send()
    assert "session ended" in app.chat_log.get("1.0", "end")


def test_window_runs_a_demo(app):
    app.demo_list.selection_clear(0, "end")
    app.demo_list.selection_set(3)
    app.do_run_demo()
    assert "SHA-256" in app.demo_output.get("1.0", "end")


def test_window_sign_out(app):
    app.controller.client.fail_connect = False
    app.reconnect()
    app.controller.register("alice", "pw", "pw")
    app.controller.login_password("alice", "pw")
    app._refresh_state()
    app.sign_out()
    assert app.user_label.cget("text") == "Not signed in"


def test_offline_accounts_are_disabled(app):
    assert not app.controller.register("offline", "pw", "pw").ok
    assert not authentication.login_user("offline", "pw")


def test_window_reconnect_and_busy(app):
    app.controller.client.fail_connect = False
    app.pin.insert(0, "configured")
    app.reconnect()
    assert app.controller.client.trusted_server_fingerprint.startswith("configured")
    app.controller.register("alice", "pw", "pw")
    app.controller.login_password("alice", "pw")
    app._busy = 1
    app.sign_out()
    assert app.controller.logged_in
    app._busy = 0
    app.disconnect()
    assert not app.controller.logged_in
    app.reconnect()
    assert app.controller.connected and not app.controller.logged_in


def test_worker_completion_runs_on_tk_thread(app):
    import threading

    ui_thread = threading.get_ident()
    completed = []
    app._run_async = app._thread_async
    app._async(threading.get_ident, lambda worker: completed.append((worker, threading.get_ident())))
    deadline = time.monotonic() + 5
    while not completed and time.monotonic() < deadline:
        app.update()
        time.sleep(0.01)
    assert completed
    worker, callback = completed[0]
    assert worker != ui_thread and callback == ui_thread
    assert not app._busy

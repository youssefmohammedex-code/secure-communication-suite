"""Tests for Member 6's command-line interface and demos.

Input is scripted by replacing the CLI prompt functions, so no terminal or
server is needed. Accounts and keys are created in memory for each test.
"""

import pytest

from modules import authentication
from ui import cli, demos


@pytest.fixture(autouse=True)
def fresh_state():
    authentication.reset_state()
    cli._client_private_keys.clear()
    yield
    authentication.reset_state()
    cli._client_private_keys.clear()


class FakeClient:
    """Stands in for SecureClient: no network, authenticate not wired yet."""

    def __init__(self, connected=True):
        self.connected = connected
        self.sent = []

    def authenticate(self, username, password):
        raise NotImplementedError

    def send_message(self, message):
        if not self.connected:
            raise ConnectionError("Client is not connected")
        self.sent.append(message)

    def receive_message(self):
        return f"Server received: {self.sent[-1]}"

    def connect(self, host="127.0.0.1", port=5000):
        if not self.connected:
            raise ConnectionRefusedError("refused")

    def disconnect(self):
        pass


def script(monkeypatch, answers=(), passwords=()):
    """Feed scripted answers to the CLI's text and password prompts."""
    text = iter(answers)
    secret = iter(passwords)
    monkeypatch.setattr(cli, "_prompt", lambda label: next(text, ""))
    monkeypatch.setattr(
        cli, "_prompt_password", lambda label="Password: ": next(secret, "")
    )


# Registration and password login ------------------------------------------


def test_register_flow_creates_account(monkeypatch, capsys):
    script(monkeypatch, ["alice"], ["pw", "pw"])
    cli.register_flow()
    assert "registered" in capsys.readouterr().out
    assert authentication.login_user("alice", "pw")


def test_register_flow_rejects_mismatched_passwords(monkeypatch, capsys):
    script(monkeypatch, ["alice"], ["pw", "different"])
    cli.register_flow()
    assert "did not match" in capsys.readouterr().out
    assert not authentication.login_user("alice", "pw")


def test_register_flow_reports_taken_username(monkeypatch, capsys):
    authentication.register_user("alice", "pw")
    script(monkeypatch, ["alice"], ["other", "other"])
    cli.register_flow()
    assert "already taken" in capsys.readouterr().out


def test_login_flow_success_returns_valid_session(monkeypatch):
    authentication.register_user("alice", "pw")
    script(monkeypatch, ["alice"], ["pw"])
    token = cli.login_flow(FakeClient())
    assert token and authentication.validate_session(token)


def test_login_flow_wrong_password_returns_none(monkeypatch, capsys):
    authentication.register_user("alice", "pw")
    script(monkeypatch, ["alice"], ["wrong"])
    assert cli.login_flow(FakeClient()) is None
    assert "Invalid username or password" in capsys.readouterr().out


def test_login_flow_reports_locked_account(monkeypatch, capsys):
    authentication.register_user("alice", "pw")
    for _ in range(authentication._MAX_FAILED_ATTEMPTS):
        authentication.login_user("alice", "wrong")
    script(monkeypatch, ["alice"], ["pw"])
    assert cli.login_flow(FakeClient()) is None
    assert "locked" in capsys.readouterr().out


def test_password_is_never_printed(monkeypatch, capsys):
    script(monkeypatch, ["alice"], ["s3cret-pass", "s3cret-pass"])
    cli.register_flow()
    script(monkeypatch, ["alice"], ["s3cret-pass"])
    cli.login_flow(FakeClient())
    assert "s3cret-pass" not in capsys.readouterr().out


# RSA challenge-response ----------------------------------------------------


def test_enroll_then_challenge_login(monkeypatch, capsys):
    authentication.register_user("alice", "pw")
    script(monkeypatch, ["alice"], ["pw"])
    cli.enroll_key_flow()
    assert "alice" in cli._client_private_keys

    script(monkeypatch, ["alice"])
    token = cli.challenge_login_flow()
    output = capsys.readouterr().out
    assert token and authentication.validate_session(token)
    assert "RSA challenge-response" in output
    assert "Replaying the same response: rejected" in output


def test_enroll_requires_correct_password(monkeypatch, capsys):
    authentication.register_user("alice", "pw")
    script(monkeypatch, ["alice"], ["wrong"])
    cli.enroll_key_flow()
    assert "alice" not in cli._client_private_keys
    assert "Invalid username or password" in capsys.readouterr().out


def test_challenge_login_without_enrolled_key(monkeypatch, capsys):
    authentication.register_user("alice", "pw")
    script(monkeypatch, ["alice"])
    assert cli.challenge_login_flow() is None
    assert "Enroll a key first" in capsys.readouterr().out


def test_challenge_login_with_another_users_key_fails(monkeypatch):
    authentication.register_user("alice", "pw")
    authentication.register_user("mallory", "pw2")
    script(monkeypatch, ["mallory"], ["pw2"])
    cli.enroll_key_flow()
    script(monkeypatch, ["alice"], ["pw"])
    cli.enroll_key_flow()
    # Mallory's client now holds alice's private key under alice's name only;
    # swapping in mallory's key for alice must fail against alice's bound key.
    cli._client_private_keys["alice"] = cli._client_private_keys["mallory"]
    script(monkeypatch, ["alice"])
    assert cli.challenge_login_flow() is None


# Messaging loop ------------------------------------------------------------


def test_message_loop_sends_and_quits(monkeypatch, capsys):
    authentication.register_user("alice", "pw")
    token = authentication.create_session("alice")
    client = FakeClient()
    script(monkeypatch, ["hello", "/quit"])
    cli.message_loop(client, token)
    assert client.sent == ["hello"]
    assert "Server received: hello" in capsys.readouterr().out


def test_message_loop_stops_when_session_expired(monkeypatch, capsys):
    authentication.register_user("alice", "pw")
    token = authentication.create_session("alice")
    authentication.destroy_session(token)
    client = FakeClient()
    script(monkeypatch, ["hello"])
    cli.message_loop(client, token)
    assert client.sent == []
    assert "Session expired" in capsys.readouterr().out


def test_message_loop_reports_connection_error(monkeypatch, capsys):
    authentication.register_user("alice", "pw")
    token = authentication.create_session("alice")
    script(monkeypatch, ["hello"])
    cli.message_loop(FakeClient(connected=False), token)
    assert "[ERROR]" in capsys.readouterr().out


# Main menu -----------------------------------------------------------------


def test_run_offline_shows_warning_and_exits(monkeypatch, capsys):
    monkeypatch.setattr(cli, "SecureClient", lambda: FakeClient(connected=False))
    script(monkeypatch, ["6"])
    cli.run()
    output = capsys.readouterr().out
    assert "DEVELOPMENT MODE" in output
    assert "Running offline" in output


def test_run_handles_unknown_option(monkeypatch, capsys):
    monkeypatch.setattr(cli, "SecureClient", lambda: FakeClient())
    script(monkeypatch, ["99", "6"])
    cli.run()
    assert "Unknown option" in capsys.readouterr().out


def test_run_register_login_chat_flow(monkeypatch, capsys):
    client = FakeClient()
    monkeypatch.setattr(cli, "SecureClient", lambda: client)
    script(
        monkeypatch,
        ["1", "alice", "2", "alice", "hi there", "/quit", "6"],
        ["pw", "pw", "pw"],
    )
    cli.run()
    assert client.sent == ["hi there"]
    assert "Logged out" in capsys.readouterr().out


# Demos ---------------------------------------------------------------------

_NO_INPUT = lambda label: ""  # noqa: E731


@pytest.mark.parametrize(
    "demo",
    [
        demos.aes_demo,
        demos.aes_file_demo,
        demos.rsa_demo,
        demos.hashing_demo,
        demos.tamper_demo,
    ],
)
def test_demos_run_with_expected_outcomes(demo, capsys):
    demo(_NO_INPUT)
    output = capsys.readouterr().out
    assert output.strip()
    assert "UNEXPECTED" not in output


def test_aes_demo_does_not_print_the_key(capsys, monkeypatch):
    key = bytes(range(32))
    monkeypatch.setattr(demos, "get_random_bytes", lambda n: key[:n])
    demos.aes_demo(_NO_INPUT)
    assert key.hex() not in capsys.readouterr().out


def test_key_management_demo_reports_missing_module(monkeypatch, capsys):
    for name in ("generate_session_keys", "get_fingerprint", "verify_fingerprint"):
        monkeypatch.delattr(demos.key_management, name, raising=False)
    demos.key_management_demo(_NO_INPUT)
    assert "not available yet" in capsys.readouterr().out


def test_key_management_demo_uses_module_when_present(monkeypatch, capsys):
    from modules import hashing_module

    monkeypatch.setattr(
        demos.key_management, "generate_session_keys",
        lambda: (b"a" * 32, b"b" * 32), raising=False,
    )
    monkeypatch.setattr(
        demos.key_management, "get_fingerprint",
        hashing_module.sha256, raising=False,
    )
    monkeypatch.setattr(
        demos.key_management, "verify_fingerprint",
        lambda key, expected: hashing_module.sha256(key) == expected,
        raising=False,
    )
    demos.key_management_demo(_NO_INPUT)
    output = capsys.readouterr().out
    assert "UNEXPECTED" not in output
    assert "not available" not in output


def test_demo_menu_runs_a_demo_then_goes_back(capsys):
    answers = iter(["4", "", "7"])
    demos.run_demo_menu(lambda label: next(answers, ""))
    assert "SHA-256" in capsys.readouterr().out


def test_demo_menu_rejects_unknown_choice(capsys):
    answers = iter(["abc", "7"])
    demos.run_demo_menu(lambda label: next(answers, ""))
    assert "Unknown option" in capsys.readouterr().out

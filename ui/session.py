"""Shared UI actions. Only the remote server can authorize an account."""

import contextlib
import io
from dataclasses import dataclass
from functools import wraps

from modules import rsa_module
from network.client import SecureClient
from ui import demos


@dataclass(frozen=True)
class Result:
    ok: bool
    message: str


def online(action):
    @wraps(action)
    def guarded(self, *args):
        if not self.connected:
            return Result(False, "Not connected. Verify the fingerprint and reconnect.")
        try:
            return action(self, *args)
        except (OSError, ValueError, TypeError, RecursionError):
            if not self.client.authenticated:
                self.username = None
            if not self.connected:
                return Result(False, "Connection lost. Reconnect and sign in again.")
            if not self.logged_in and action.__name__ == "send":
                return Result(False, "Your session ended. Please sign in again.")
            return Result(False, "Request rejected. Check the input and size.")
    return guarded


class Controller:
    def __init__(self, client=None, host="127.0.0.1", port=5000, fingerprint=None):
        self.client = client if client is not None else SecureClient()
        self.host, self.port, self.fingerprint = host, port, fingerprint
        self.username = None
        self._private_keys = {}

    @property
    def connected(self):
        return self.client.connected

    @property
    def logged_in(self):
        return self.connected and self.client.authenticated and bool(self.username)

    def connect(self):
        previous = self.client.trusted_server_fingerprint
        self.disconnect()
        if not self.host or not 1 <= self.port <= 65535:
            return Result(False, "Offline. Enter a host and port from 1 to 65535.")
        try:
            self.client.connect(self.host, self.port, self.fingerprint)
        except (OSError, ValueError, TypeError, RecursionError):
            return Result(False, "Offline. Check server availability and trusted fingerprint.")
        if previous != self.client.trusted_server_fingerprint:
            self._private_keys.clear()
        return Result(True, f"Connected to {self.host}:{self.port}. Server verified.")

    def disconnect(self):
        self.username = None
        self.client.disconnect()
        return Result(True, "Disconnected.")

    @online
    def logout(self):
        self.username = None
        if not self.client.logout():
            return Result(False, "Disconnected during logout.")
        return Result(True, "Logged out.")

    @online
    def register(self, username, password, confirm):
        if self.logged_in:
            return Result(False, "Sign out before registering.")
        if not username or not password:
            return Result(False, "Enter a username and a password.")
        if password != confirm:
            return Result(False, "The passwords do not match.")
        if not self.client.register(username, password):
            return Result(False, "Registration failed. Username already taken or invalid input.")
        return Result(True, "Account created. You can sign in with your registered username.")

    @online
    def login_password(self, username, password):
        if self.logged_in:
            return Result(False, "Sign out first.")
        if not username or not password:
            return Result(False, "Enter your username and password.")
        if not self.client.authenticate(username, password):
            return Result(False, "Invalid username or password. After five failures "
                          "an account is locked for five minutes.")
        self.username = username
        return Result(True, f"Signed in as {username}.")

    @online
    def enroll_key(self, username, password):
        result = self.login_password(username, password)
        if not result.ok:
            return result
        try:
            private, public = rsa_module.generate_key_pair()
            enrolled = self.client.enroll_public_key(public)
            if enrolled:
                self._private_keys[username] = private
        finally:
            if self.connected:
                ended = self.logout()
                if not ended.ok:
                    self.disconnect()
        if not self.connected:
            return Result(False, "Connection lost during enrollment. Reconnect.")
        if not enrolled:
            return Result(False, "Enrollment failed.")
        return Result(True, "RSA key enrolled in memory. Sign in with RSA.")

    @online
    def login_challenge(self, username):
        if self.logged_in:
            return Result(False, "Sign out first.")
        private = self._private_keys.get(username)
        if not private:
            return Result(False, "Enroll a key first in this client.")
        challenge = self.client.request_challenge(username)
        if not challenge or not self.client.respond_to_challenge(rsa_module.sign(challenge, private)):
            return Result(False, "RSA login failed. Check enrollment or account lockout.")
        self.username = username
        return Result(True, f"Signed in as {username} with RSA challenge-response.")

    @online
    def send(self, text):
        if not self.logged_in:
            self.username = None
            return Result(False, "Your session ended. Please sign in again.")
        if not text:
            return Result(False, "Enter a message.")
        self.client.send_message(text)
        return Result(True, self.client.receive_message())

    def run_demo(self, index, text=""):
        _, demo = demos.DEMOS[index]
        buffer = io.StringIO()
        with contextlib.redirect_stdout(buffer):
            try:
                demo(lambda label: text)
            except (ValueError, TypeError, OSError):
                print("[ERROR] Demo failed. Check the input.")
        return buffer.getvalue()

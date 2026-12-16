"""Server-only binding between a secure transport and Member 6's account store."""

from threading import RLock

from modules import authentication as auth
from network.security_utils import decode_bytes, encode_bytes

# Serialize compound store operations across all server workers. No socket I/O
# while holding this lock. PBKDF2 is deliberately serialized for this small lab.
_store_lock = RLock()
FIELDS = {
    "register": {"username", "password"},
    "login": {"username", "password"},
    "enroll_key": {"public_key"},
    "challenge_request": {"username"},
    "challenge_response": {"signature"},
    "logout": set(),
}
LIMITS = {"username": 128, "password": 1024, "public_key": 1024, "signature": 344}


def validate(packet):
    expected = FIELDS[packet["type"]]
    if set(packet) != expected | {"type"}:
        raise ValueError("Invalid fields")
    for field in expected:
        value = packet[field]
        if not isinstance(value, str) or not 0 < len(value.encode()) <= LIMITS[field]:
            raise ValueError("Invalid field")
        if field == "username" and (not value.strip() or not value.isprintable()):
            raise ValueError("Invalid username")


class ConnectionAccount:
    def __init__(self):
        self.token = None
        self.pending = None

    def _cancel(self):
        if self.pending:
            auth.discard_challenge(self.pending[1])
            self.pending = None

    def close(self):
        with _store_lock:
            self._cancel()
            if self.token:
                auth.destroy_session(self.token)
                self.token = None

    def active(self):
        with _store_lock:
            if self.token and auth.validate_session(self.token):
                return True
            self.token = None
            return False

    def handle(self, packet):
        with _store_lock:
            try:
                validate(packet)
                return self._dispatch(packet)
            except (TypeError, ValueError):
                self._cancel()
                return "error", "Invalid account request"

    def _dispatch(self, packet):
        kind = packet["type"]
        if kind != "challenge_response":
            self._cancel()
        if kind == "logout":
            self.close()
            return "logout_result", "ok"
        if kind == "enroll_key":
            if not self.active():
                return "error", "Authentication required"
            username = auth.session_username(self.token)
            ok = auth.set_user_public_key(username, decode_bytes(packet["public_key"]))
            return "enroll_key_result", "ok" if ok else "denied"
        if self.active():
            return "error", "Log out first"

        username = packet.get("username")
        if kind == "register":
            ok = auth.register_user(username, packet["password"])
            return "register_result", "ok" if ok else "denied"
        if kind == "challenge_request":
            challenge = auth.generate_challenge()
            self.pending = username, challenge
            return "challenge", encode_bytes(challenge)
        if kind == "challenge_response":
            if not self.pending:
                return "challenge_response_result", "denied"
            username, challenge = self.pending
            signature = decode_bytes(packet["signature"])
            if len(signature) != 256 or auth.is_account_locked(username):
                self._cancel()
                return "challenge_response_result", "denied"
            self.pending = None
            ok = auth.authenticate_challenge(username, challenge, signature)
        else:
            ok = auth.login_user(username, packet["password"])
        if ok:
            self.token = auth.create_session(username)
        return kind + "_result", "ok" if ok else "denied"

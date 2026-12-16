"""Authentication module: passwords, RSA challenge-response and sessions.

Interface (docs/interfaces.md, Member 6):

    register_user(username: str, password: str) -> bool
    login_user(username: str, password: str) -> bool
    generate_challenge() -> bytes
    verify_challenge(challenge: bytes, signature: bytes, public_key: bytes) -> bool
    create_session(username: str) -> str
    validate_session(token: str) -> bool

Passwords are never stored in the clear. Each account keeps a random salt and
the PBKDF2-SHA256 derivation of its password; login re-derives the key and
compares it in constant time. Repeated failures lock the account for a cooldown
period so an attacker cannot try passwords without limit.

RSA challenge-response proves a user holds the private key for the public key
bound to their account, without that key ever leaving the client. A challenge is
random, single-use and expires, so a captured signature cannot be replayed.

State lives in process memory only. Nothing is written to disk, so no password,
salt or session token is persisted or committed. The server owns this state: it
creates and validates tokens retained by individual connection handlers.
"""

import secrets
import time
from dataclasses import dataclass, field

from Crypto.Hash import SHA256
from Crypto.Protocol.KDF import PBKDF2

from modules import rsa_module

# Password hashing.
_SALT_BYTES = 16
_PBKDF2_ROUNDS = 200_000
_DERIVED_KEY_BYTES = 32
# Fixed salt used only to burn the same time for unknown usernames.
_DUMMY_SALT = b"\x00" * _SALT_BYTES

# Account lockout.
_MAX_FAILED_ATTEMPTS = 5
_LOCKOUT_SECONDS = 300

# Challenge-response.
_CHALLENGE_BYTES = 32
_CHALLENGE_TTL_SECONDS = 60

# Sessions.
_SESSION_TOKEN_BYTES = 32
_SESSION_TTL_SECONDS = 3600


@dataclass(repr=False)
class _Account:
    salt: bytes
    derived_key: bytes
    public_key: bytes | None = None
    failed_attempts: int = 0
    locked_until: float = 0.0


@dataclass(repr=False)
class _Session:
    username: str
    expires_at: float


@dataclass(repr=False)
class _Challenge:
    value: bytes
    expires_at: float
    used: bool = False


@dataclass(repr=False)
class _Store:
    """All authentication state for one server process."""

    accounts: dict[str, _Account] = field(default_factory=dict)
    sessions: dict[str, _Session] = field(default_factory=dict)
    challenges: dict[bytes, _Challenge] = field(default_factory=dict)


_store = _Store()


def reset_state() -> None:
    """Discard all accounts, sessions and challenges.

    Intended for tests and for restarting a fresh server; there is no on-disk
    state to clear.
    """
    global _store
    _store = _Store()


def _now() -> float:
    return time.monotonic()


def _require_text(value, name: str) -> None:
    if not isinstance(value, str):
        raise TypeError(f"{name} must be a str, not {type(value).__name__}")
    if not value:
        raise ValueError(f"{name} must not be empty")


def _derive_key(password: str, salt: bytes) -> bytes:
    return PBKDF2(
        password.encode("utf-8"),
        salt,
        dkLen=_DERIVED_KEY_BYTES,
        count=_PBKDF2_ROUNDS,
        hmac_hash_module=SHA256,
    )


def register_user(username: str, password: str) -> bool:
    """Create an account with a salted PBKDF2-SHA256 password hash.

    Returns False if the username is already taken. The password is derived
    with a fresh random salt and never kept in the clear.
    """
    _require_text(username, "username")
    _require_text(password, "password")

    if username in _store.accounts:
        return False

    salt = secrets.token_bytes(_SALT_BYTES)
    _store.accounts[username] = _Account(
        salt=salt,
        derived_key=_derive_key(password, salt),
    )
    return True


def set_user_public_key(username: str, public_key: bytes) -> bool:
    """Bind an RSA public key to a registered user for challenge-response.

    The key must be a valid RSA public key, and only a registered user can have
    one. Returns False if the user does not exist.
    """
    _require_text(username, "username")
    if not isinstance(public_key, (bytes, bytearray)):
        raise TypeError("public_key must be bytes")

    account = _store.accounts.get(username)
    if account is None:
        return False

    # Reject anything that is not a usable RSA public key. verify() returns
    # False for a bad signature even with a valid key, so validate the key by
    # importing it rather than by a verification result.
    try:
        if rsa_module._import_key(bytes(public_key)).has_private():
            return False
    except (ValueError, IndexError, TypeError) as exc:
        raise ValueError("Invalid RSA public key") from exc

    account.public_key = bytes(public_key)
    return True


def _account_is_locked(account: _Account) -> bool:
    if account.locked_until and _now() < account.locked_until:
        return True
    if account.locked_until and _now() >= account.locked_until:
        # Lock expired: reset the counter so the user gets a fresh allowance.
        account.locked_until = 0.0
        account.failed_attempts = 0
    return False


def login_user(username: str, password: str) -> bool:
    """Verify a password, enforcing account lockout on repeated failures.

    Returns True only for a correct password on an unlocked account. A locked
    account returns False until its cooldown passes. An unknown username also
    returns False, without revealing which half of the pair was wrong.
    """
    _require_text(username, "username")
    _require_text(password, "password")

    account = _store.accounts.get(username)
    if account is None:
        # Do the same PBKDF2 work as for a real account so response time does
        # not reveal whether the username exists.
        _derive_key(password, _DUMMY_SALT)
        return False

    if _account_is_locked(account):
        # Match the work of unknown-user and incorrect-password failures.
        _derive_key(password, _DUMMY_SALT)
        return False

    candidate = _derive_key(password, account.salt)
    if secrets.compare_digest(candidate, account.derived_key):
        account.failed_attempts = 0
        account.locked_until = 0.0
        return True

    account.failed_attempts += 1
    if account.failed_attempts >= _MAX_FAILED_ATTEMPTS:
        account.locked_until = _now() + _LOCKOUT_SECONDS
    return False


def is_account_locked(username: str) -> bool:
    """Return whether the account is currently in a lockout cooldown."""
    account = _store.accounts.get(username)
    if account is None:
        return False
    return _account_is_locked(account)


def _purge_expired_challenges() -> None:
    now = _now()
    expired = [
        value for value, ch in _store.challenges.items() if ch.expires_at <= now
    ]
    for value in expired:
        del _store.challenges[value]


def generate_challenge() -> bytes:
    """Return a fresh random challenge and record it as pending and unused.

    Each challenge is single-use and expires, so a signature over it cannot be
    replayed once consumed or after it times out.
    """
    _purge_expired_challenges()
    value = secrets.token_bytes(_CHALLENGE_BYTES)
    _store.challenges[value] = _Challenge(
        value=value,
        expires_at=_now() + _CHALLENGE_TTL_SECONDS,
    )
    return value


def discard_challenge(challenge: bytes) -> None:
    """Cancel an unfinished challenge when its connection changes state."""
    _store.challenges.pop(challenge, None)


def verify_challenge(
    challenge: bytes, signature: bytes, public_key: bytes
) -> bool:
    """Verify a signature over a pending challenge and consume it.

    Returns True only when the challenge was issued here, has not expired, has
    not been used, and the signature verifies under public_key. The challenge
    is marked used on any verification attempt so it cannot be retried.
    """
    if not isinstance(challenge, (bytes, bytearray)):
        return False

    record = _store.challenges.pop(bytes(challenge), None)
    if record is None or record.used or record.expires_at <= _now():
        return False

    # Single-use: consume it regardless of whether the signature checks out.
    record.used = True

    return rsa_module.verify(bytes(challenge), signature, public_key)


def authenticate_challenge(
    username: str, challenge: bytes, signature: bytes
) -> bool:
    """Verify challenge-response against the key bound to a given user.

    This ties the signature to a specific account: the public key must be the
    one registered for username, not any key the client supplies.
    """
    _require_text(username, "username")
    account = _store.accounts.get(username)
    if account is None or account.public_key is None:
        # Still consume the challenge so it cannot be reused.
        verify_challenge(challenge, signature, b"")
        return False
    return verify_challenge(challenge, signature, account.public_key)


def _purge_expired_sessions() -> None:
    now = _now()
    expired = [
        token for token, s in _store.sessions.items() if s.expires_at <= now
    ]
    for token in expired:
        del _store.sessions[token]


def create_session(username: str) -> str:
    """Create a session for a registered user and return its token.

    Raises ValueError for an unknown user, so a session can never name an
    account that does not exist. The token is a random hex string.
    """
    _require_text(username, "username")
    if username not in _store.accounts:
        raise ValueError("Cannot create a session for an unknown user")

    _purge_expired_sessions()
    token = secrets.token_hex(_SESSION_TOKEN_BYTES)
    _store.sessions[token] = _Session(
        username=username,
        expires_at=_now() + _SESSION_TTL_SECONDS,
    )
    return token


def validate_session(token: str) -> bool:
    """Return whether a session token is known and not expired.

    An expired token is removed on the first validation that sees it.
    """
    if not isinstance(token, str) or not token:
        return False

    session = _store.sessions.get(token)
    if session is None:
        return False
    if session.expires_at <= _now():
        del _store.sessions[token]
        return False
    return True


def session_username(token: str) -> str | None:
    """Return the username for a valid session token, or None."""
    if not validate_session(token):
        return None
    return _store.sessions[token].username


def destroy_session(token: str) -> None:
    """Remove a session token if present (logout)."""
    _store.sessions.pop(token, None)

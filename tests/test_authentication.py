"""Tests for Member 6's authentication module."""

import pytest

from modules import authentication, rsa_module


@pytest.fixture(autouse=True)
def fresh_state():
    """Start every test with empty in-memory authentication state."""
    authentication.reset_state()
    yield
    authentication.reset_state()


@pytest.fixture
def clock(monkeypatch):
    """Replace the module clock with one the test controls.

    Returns a callable; call clock.advance(seconds) to move time forward.
    """

    class Clock:
        def __init__(self):
            self.t = 1000.0

        def advance(self, seconds):
            self.t += seconds

    fake = Clock()
    monkeypatch.setattr(authentication, "_now", lambda: fake.t)
    return fake


@pytest.fixture(scope="module")
def key_pair():
    return rsa_module.generate_key_pair()


# Registration and password login ------------------------------------------


def test_register_then_login_succeeds():
    assert authentication.register_user("alice", "correct horse") is True
    assert authentication.login_user("alice", "correct horse") is True


def test_register_rejects_duplicate_username():
    assert authentication.register_user("alice", "pw-one") is True
    assert authentication.register_user("alice", "pw-two") is False
    # The original password still works; it was not overwritten.
    assert authentication.login_user("alice", "pw-one") is True
    assert authentication.login_user("alice", "pw-two") is False


def test_login_wrong_password_fails():
    authentication.register_user("alice", "right")
    assert authentication.login_user("alice", "wrong") is False


def test_login_unknown_user_fails():
    assert authentication.login_user("nobody", "whatever") is False


def test_login_unknown_user_still_does_password_hashing(monkeypatch):
    """An unknown username must cost a PBKDF2 derivation, like a real one."""
    calls = []
    real = authentication._derive_key

    def counting(password, salt):
        calls.append(salt)
        return real(password, salt)

    monkeypatch.setattr(authentication, "_derive_key", counting)
    assert authentication.login_user("nobody", "whatever") is False
    assert len(calls) == 1


@pytest.mark.parametrize("bad", [None, 123, b"bytes", ""])
def test_register_rejects_bad_inputs(bad):
    with pytest.raises((TypeError, ValueError)):
        authentication.register_user(bad, "pw")
    with pytest.raises((TypeError, ValueError)):
        authentication.register_user("user", bad)


def test_password_hash_is_salted_and_not_stored_plainly():
    authentication.register_user("alice", "same-password")
    authentication.register_user("bob", "same-password")
    a = authentication._store.accounts["alice"]
    b = authentication._store.accounts["bob"]
    assert a.salt != b.salt
    assert a.derived_key != b.derived_key  # same password, different salt
    assert b"same-password" not in a.derived_key
    assert a.derived_key != b"same-password".ljust(32, b"\0")


# Account lockout -----------------------------------------------------------


def test_account_locks_after_repeated_failures(clock):
    authentication.register_user("alice", "right")
    for _ in range(authentication._MAX_FAILED_ATTEMPTS):
        assert authentication.login_user("alice", "wrong") is False
    assert authentication.is_account_locked("alice") is True
    # Even the correct password is refused while locked.
    assert authentication.login_user("alice", "right") is False


def test_lockout_expires_after_cooldown(clock):
    authentication.register_user("alice", "right")
    for _ in range(authentication._MAX_FAILED_ATTEMPTS):
        authentication.login_user("alice", "wrong")
    assert authentication.is_account_locked("alice") is True

    clock.advance(authentication._LOCKOUT_SECONDS + 1)
    assert authentication.is_account_locked("alice") is False
    assert authentication.login_user("alice", "right") is True


def test_successful_login_resets_failure_counter(clock):
    authentication.register_user("alice", "right")
    for _ in range(authentication._MAX_FAILED_ATTEMPTS - 1):
        authentication.login_user("alice", "wrong")
    assert authentication.login_user("alice", "right") is True
    # Counter reset: the account should not lock on the next single failure.
    authentication.login_user("alice", "wrong")
    assert authentication.is_account_locked("alice") is False


# Challenge-response --------------------------------------------------------


def test_challenges_are_fresh_and_sized():
    c1 = authentication.generate_challenge()
    c2 = authentication.generate_challenge()
    assert isinstance(c1, bytes) and len(c1) == authentication._CHALLENGE_BYTES
    assert c1 != c2


def test_verify_challenge_accepts_valid_signature(key_pair):
    private_key, public_key = key_pair
    challenge = authentication.generate_challenge()
    signature = rsa_module.sign(challenge, private_key)
    assert authentication.verify_challenge(challenge, signature, public_key)


def test_challenge_is_single_use(key_pair):
    private_key, public_key = key_pair
    challenge = authentication.generate_challenge()
    signature = rsa_module.sign(challenge, private_key)
    assert authentication.verify_challenge(challenge, signature, public_key)
    # Replaying the same challenge and signature is rejected.
    assert not authentication.verify_challenge(challenge, signature, public_key)


def test_failed_attempt_still_consumes_challenge(key_pair):
    private_key, public_key = key_pair
    challenge = authentication.generate_challenge()
    bad_signature = b"\x00" * 256
    assert not authentication.verify_challenge(
        challenge, bad_signature, public_key
    )
    # The challenge is now spent; a correct signature cannot rescue it.
    good_signature = rsa_module.sign(challenge, private_key)
    assert not authentication.verify_challenge(
        challenge, good_signature, public_key
    )


def test_challenge_expires(clock, key_pair):
    private_key, public_key = key_pair
    challenge = authentication.generate_challenge()
    clock.advance(authentication._CHALLENGE_TTL_SECONDS + 1)
    signature = rsa_module.sign(challenge, private_key)
    assert not authentication.verify_challenge(challenge, signature, public_key)


def test_unknown_challenge_is_rejected(key_pair):
    private_key, public_key = key_pair
    forged = b"\x11" * authentication._CHALLENGE_BYTES
    signature = rsa_module.sign(forged, private_key)
    assert not authentication.verify_challenge(forged, signature, public_key)


def test_wrong_key_fails_challenge(key_pair):
    _, public_key = key_pair
    other_private, _ = rsa_module.generate_key_pair()
    challenge = authentication.generate_challenge()
    signature = rsa_module.sign(challenge, other_private)
    assert not authentication.verify_challenge(challenge, signature, public_key)


# Public key binding and per-user challenge auth ----------------------------


def test_public_key_binds_to_registered_user(key_pair):
    _, public_key = key_pair
    authentication.register_user("alice", "pw")
    assert authentication.set_user_public_key("alice", public_key) is True
    assert authentication.set_user_public_key("ghost", public_key) is False


def test_set_public_key_rejects_garbage():
    authentication.register_user("alice", "pw")
    with pytest.raises(ValueError):
        authentication.set_user_public_key("alice", b"not a key")


def test_authenticate_challenge_uses_the_users_own_key(key_pair):
    private_key, public_key = key_pair
    authentication.register_user("alice", "pw")
    authentication.set_user_public_key("alice", public_key)

    challenge = authentication.generate_challenge()
    signature = rsa_module.sign(challenge, private_key)
    assert authentication.authenticate_challenge("alice", challenge, signature)


def test_authenticate_challenge_rejects_other_users_key(key_pair):
    _, public_key = key_pair
    attacker_private, _ = rsa_module.generate_key_pair()
    authentication.register_user("alice", "pw")
    authentication.set_user_public_key("alice", public_key)

    challenge = authentication.generate_challenge()
    # Attacker signs with their own key, not alice's bound key.
    signature = rsa_module.sign(challenge, attacker_private)
    assert not authentication.authenticate_challenge(
        "alice", challenge, signature
    )


def test_authenticate_challenge_without_bound_key_fails(key_pair):
    private_key, _ = key_pair
    authentication.register_user("alice", "pw")  # no key bound
    challenge = authentication.generate_challenge()
    signature = rsa_module.sign(challenge, private_key)
    assert not authentication.authenticate_challenge(
        "alice", challenge, signature
    )
    # The challenge was still consumed.
    assert challenge not in authentication._store.challenges


# Sessions ------------------------------------------------------------------


def test_create_and_validate_session():
    authentication.register_user("alice", "pw")
    token = authentication.create_session("alice")
    assert isinstance(token, str) and token
    assert authentication.validate_session(token) is True
    assert authentication.session_username(token) == "alice"


def test_create_session_rejects_unknown_user():
    with pytest.raises(ValueError):
        authentication.create_session("nobody")


def test_validate_rejects_unknown_or_bad_tokens():
    assert authentication.validate_session("deadbeef") is False
    assert authentication.validate_session("") is False
    assert authentication.validate_session(None) is False


def test_session_tokens_are_unique():
    authentication.register_user("alice", "pw")
    tokens = {authentication.create_session("alice") for _ in range(20)}
    assert len(tokens) == 20


def test_session_expires(clock):
    authentication.register_user("alice", "pw")
    token = authentication.create_session("alice")
    assert authentication.validate_session(token) is True
    clock.advance(authentication._SESSION_TTL_SECONDS + 1)
    assert authentication.validate_session(token) is False
    assert authentication.session_username(token) is None


def test_destroy_session_is_logout():
    authentication.register_user("alice", "pw")
    token = authentication.create_session("alice")
    authentication.destroy_session(token)
    assert authentication.validate_session(token) is False

"""Tests for Member 5's key management module.

Keys are written to a temporary directory via SCS_KEYSTORE_DIR, never to the
repository (docs/test_plan.md §5 and §8).
"""

import json
import time

import pytest

from modules import key_management, rsa_module


@pytest.fixture(autouse=True)
def temp_keystore(tmp_path, monkeypatch):
    monkeypatch.setenv("SCS_KEYSTORE_DIR", str(tmp_path))
    return tmp_path


@pytest.fixture(scope="module")
def public_key():
    _, public = rsa_module.generate_key_pair()
    return public


# Session key generation ----------------------------------------------------


def test_session_key_is_32_random_bytes():
    key = key_management.generate_session_key()
    assert isinstance(key, bytes) and len(key) == 32
    assert key != key_management.generate_session_key()


def test_session_keys_are_independent_and_32_bytes():
    aes_key, hmac_key = key_management.generate_session_keys()
    assert len(aes_key) == len(hmac_key) == 32
    assert aes_key != hmac_key


# Encrypted storage ---------------------------------------------------------


def test_save_then_load_round_trip():
    key = key_management.generate_session_key()
    key_management.save_key("session", key, "correct-password")
    assert key_management.load_key("session", "correct-password") == key


def test_load_with_wrong_password_fails():
    key = key_management.generate_session_key()
    key_management.save_key("session", key, "right")
    with pytest.raises(ValueError):
        key_management.load_key("session", "wrong")


def test_stored_file_does_not_contain_the_key(temp_keystore):
    key = key_management.generate_session_key()
    key_management.save_key("session", key, "pw")
    raw = (temp_keystore / "session.json").read_bytes()
    assert key not in raw
    record = json.loads(raw)
    # Only encrypted material and parameters are stored, never the plaintext.
    assert set(record) >= {"salt", "nonce", "ciphertext", "tag", "created_at"}


def test_tampered_file_is_rejected(temp_keystore):
    key_management.save_key("session", key_management.generate_session_key(), "pw")
    path = temp_keystore / "session.json"
    record = json.loads(path.read_text())
    ct = bytearray(key_management._b64d(record["ciphertext"]))
    ct[0] ^= 0x01
    record["ciphertext"] = key_management._b64e(bytes(ct))
    path.write_text(json.dumps(record))
    with pytest.raises(ValueError):
        key_management.load_key("session", "pw")


def test_load_missing_key_raises():
    with pytest.raises(FileNotFoundError):
        key_management.load_key("absent", "pw")


def test_key_name_rejects_path_traversal():
    with pytest.raises(ValueError):
        key_management.save_key("../escape", b"x" * 32, "pw")
    with pytest.raises(ValueError):
        key_management.save_key("sub/dir", b"x" * 32, "pw")


# Fingerprints --------------------------------------------------------------


def test_fingerprint_is_stable_for_one_key(public_key):
    assert key_management.get_fingerprint(public_key) == (
        key_management.get_fingerprint(public_key)
    )


def test_fingerprints_differ_between_keys(public_key):
    _, other = rsa_module.generate_key_pair()
    assert key_management.get_fingerprint(public_key) != (
        key_management.get_fingerprint(other)
    )


def test_fingerprint_ignores_pem_vs_der(public_key):
    from Crypto.PublicKey import RSA

    der = RSA.import_key(public_key).public_key().export_key(format="DER")
    assert key_management.get_fingerprint(public_key) == (
        key_management.get_fingerprint(der)
    )


def test_verify_fingerprint_accepts_match_and_rejects_mismatch(public_key):
    fp = key_management.get_fingerprint(public_key)
    assert key_management.verify_fingerprint(public_key, fp) is True
    # With and without colons, any case.
    assert key_management.verify_fingerprint(public_key, fp.replace(":", ""))
    assert key_management.verify_fingerprint(public_key, fp.upper())

    _, other = rsa_module.generate_key_pair()
    other_fp = key_management.get_fingerprint(other)
    assert key_management.verify_fingerprint(public_key, other_fp) is False


def test_verify_fingerprint_rejects_bad_inputs(public_key):
    assert key_management.verify_fingerprint(public_key, None) is False
    assert key_management.verify_fingerprint(b"not a key", "aa:bb") is False


def test_get_fingerprint_rejects_invalid_key():
    with pytest.raises(ValueError):
        key_management.get_fingerprint(b"not a key")


# Rotation and expiry -------------------------------------------------------


def test_rotate_produces_a_new_key():
    original = key_management.generate_session_key()
    key_management.save_key("session", original, "pw")
    rotated = key_management.rotate_key("session", "pw")
    assert rotated != original
    assert key_management.load_key("session", "pw") == rotated


def test_rotate_with_wrong_password_does_not_change_key():
    original = key_management.generate_session_key()
    key_management.save_key("session", original, "pw")
    with pytest.raises(ValueError):
        key_management.rotate_key("session", "wrong")
    assert key_management.load_key("session", "pw") == original


def test_is_key_expired_false_for_fresh_key():
    key_management.save_key("session", key_management.generate_session_key(), "pw")
    assert key_management.is_key_expired("session") is False


def test_is_key_expired_true_for_unknown_key():
    assert key_management.is_key_expired("absent") is True


def test_expired_key_is_rejected(temp_keystore):
    key_management.save_key("session", key_management.generate_session_key(), "pw")
    path = temp_keystore / "session.json"
    record = json.loads(path.read_text())
    # Backdate creation beyond the lifetime.
    record["created_at"] = time.time() - record["lifetime"] - 1
    path.write_text(json.dumps(record))
    assert key_management.is_key_expired("session") is True
    with pytest.raises(ValueError, match="expired"):
        key_management.load_key("session", "pw")

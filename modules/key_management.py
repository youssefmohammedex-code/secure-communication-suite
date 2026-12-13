"""Key management: session keys, encrypted storage, fingerprints and expiry.

Interface (docs/interfaces.md, Member 5):

    generate_session_key() -> bytes
    generate_session_keys() -> tuple[bytes, bytes]
    save_key(name, key, password)
    load_key(name, password) -> bytes
    get_fingerprint(public_key: bytes) -> str
    verify_fingerprint(public_key: bytes, expected: str) -> bool
    rotate_key(name, password)
    is_key_expired(name) -> bool

Session keys are 32 random bytes from the system CSPRNG; generate_session_keys
returns independent AES and HMAC keys so compromise of one does not reveal the
other (docs/network_protocol.md, rule 5).

Stored keys are never written in the clear. save_key derives a storage key from
the password with PBKDF2-SHA256 over a fresh random salt and encrypts the key
material with AES-256-GCM (Member 2's module). load_key re-derives the storage
key and fails if the password is wrong or the file was tampered with, because
GCM verification fails. The plaintext key exists only in memory.

Public-key fingerprints are SHA-256 over the key's canonical DER encoding, so
the same key always produces the same fingerprint regardless of PEM formatting
(docs/interfaces.md, Member 5). verify_fingerprint compares in constant time.

Keys carry a creation time and a lifetime; is_key_expired and load_key reject a
key past its lifetime so expired material is not used (docs/interfaces.md).
"""

import base64
import json
import os
import time
from hmac import compare_digest
from pathlib import Path

from Crypto.Hash import SHA256
from Crypto.Protocol.KDF import PBKDF2
from Crypto.PublicKey import RSA
from Crypto.Random import get_random_bytes

from modules import aes_module

_SESSION_KEY_BYTES = 32
_STORAGE_SALT_BYTES = 16
_PBKDF2_ROUNDS = 200_000
_STORAGE_KEY_BYTES = 32
_KEY_LIFETIME_SECONDS = 30 * 24 * 60 * 60  # 30 days
_KEYSTORE_FORMAT = 1


def _keystore_dir() -> Path:
    """Directory holding encrypted key files.

    Defaults to ``data/keys`` under the project, overridable with the
    SCS_KEYSTORE_DIR environment variable (used by tests). ``data/`` is in
    .gitignore, so stored keys are never committed.
    """
    override = os.environ.get("SCS_KEYSTORE_DIR")
    base = Path(override) if override else Path("data") / "keys"
    base.mkdir(parents=True, exist_ok=True)
    return base


def _key_path(name: str) -> Path:
    if not isinstance(name, str) or not name:
        raise ValueError("Key name must be a non-empty string")
    # Keep the name a single path component so it cannot escape the keystore.
    if any(sep in name for sep in ("/", "\\", "..")) or os.path.isabs(name):
        raise ValueError("Key name must not contain path separators")
    return _keystore_dir() / f"{name}.json"


def _b64e(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _b64d(text: str) -> bytes:
    return base64.b64decode(text)


def generate_session_key() -> bytes:
    """Return a fresh 32-byte random session key."""
    return get_random_bytes(_SESSION_KEY_BYTES)


def generate_session_keys() -> tuple[bytes, bytes]:
    """Return independent (aes_key, hmac_key), each 32 random bytes.

    The two keys are generated separately so they share no material.
    """
    return (
        get_random_bytes(_SESSION_KEY_BYTES),
        get_random_bytes(_SESSION_KEY_BYTES),
    )


def _derive_storage_key(password: str, salt: bytes) -> bytes:
    if not isinstance(password, str) or not password:
        raise ValueError("Password must be a non-empty string")
    return PBKDF2(
        password.encode("utf-8"),
        salt,
        dkLen=_STORAGE_KEY_BYTES,
        count=_PBKDF2_ROUNDS,
        hmac_hash_module=SHA256,
    )


def save_key(name, key, password) -> None:
    """Encrypt key material under a password and store it on disk.

    The storage key is derived from the password with PBKDF2-SHA256 over a
    fresh salt, and the key material is sealed with AES-256-GCM. A creation
    time is recorded for expiry. The plaintext key is never written to disk.
    """
    if not isinstance(key, (bytes, bytearray)):
        raise TypeError("key must be bytes")
    key = bytes(key)
    if not key:
        raise ValueError("key must not be empty")

    path = _key_path(name)
    salt = get_random_bytes(_STORAGE_SALT_BYTES)
    storage_key = _derive_storage_key(password, salt)
    sealed = aes_module.encrypt(key, storage_key)

    record = {
        "format": _KEYSTORE_FORMAT,
        "name": name,
        "created_at": time.time(),
        "lifetime": _KEY_LIFETIME_SECONDS,
        "salt": _b64e(salt),
        "nonce": _b64e(sealed["nonce"]),
        "ciphertext": _b64e(sealed["ciphertext"]),
        "tag": _b64e(sealed["tag"]),
    }

    # Write atomically so a crash cannot leave a half-written key file.
    tmp = path.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(record), encoding="utf-8")
    os.replace(tmp, path)


def _read_record(name) -> dict:
    path = _key_path(name)
    if not path.exists():
        raise FileNotFoundError(f"No stored key named {name!r}")
    try:
        record = json.loads(path.read_text(encoding="utf-8"))
    except (ValueError, OSError) as exc:
        raise ValueError("Key file is corrupt") from exc
    if not isinstance(record, dict) or record.get("format") != _KEYSTORE_FORMAT:
        raise ValueError("Unrecognized key file format")
    return record


def _record_is_expired(record: dict) -> bool:
    created = record.get("created_at")
    lifetime = record.get("lifetime", _KEY_LIFETIME_SECONDS)
    if not isinstance(created, (int, float)):
        return True
    return time.time() >= created + lifetime


def load_key(name, password) -> bytes:
    """Return the stored key after verifying the password and expiry.

    Raises ValueError if the password is wrong or the file was tampered with
    (AES-GCM verification fails) and if the key has expired.
    """
    record = _read_record(name)
    if _record_is_expired(record):
        raise ValueError(f"Key {name!r} has expired")

    salt = _b64d(record["salt"])
    storage_key = _derive_storage_key(password, salt)
    sealed = {
        "nonce": _b64d(record["nonce"]),
        "ciphertext": _b64d(record["ciphertext"]),
        "tag": _b64d(record["tag"]),
    }
    try:
        return aes_module.decrypt(sealed, storage_key)
    except (ValueError, KeyError) as exc:
        # Wrong password or tampered file both surface as a GCM failure.
        raise ValueError("Wrong password or corrupted key file") from exc


def rotate_key(name, password) -> bytes:
    """Replace a stored key with fresh random material and return it.

    The current password is required to confirm ownership; a wrong password
    (or expired key) raises before anything is replaced. Returns the new key.
    """
    load_key(name, password)  # Authorize: fails on wrong password or expiry.
    new_key = generate_session_key()
    save_key(name, new_key, password)
    return new_key


def is_key_expired(name) -> bool:
    """Return whether a stored key is past its lifetime.

    An unknown key is treated as expired (not usable).
    """
    try:
        record = _read_record(name)
    except (FileNotFoundError, ValueError):
        return True
    return _record_is_expired(record)


def _canonical_public_der(public_key: bytes) -> bytes:
    """Return the DER encoding of an RSA public key, or raise ValueError.

    Importing then re-exporting as DER normalizes PEM/DER differences so the
    same key always fingerprints the same way.
    """
    if not isinstance(public_key, (bytes, bytearray)):
        raise TypeError("public_key must be bytes")
    try:
        key = RSA.import_key(bytes(public_key))
    except (ValueError, IndexError, TypeError) as exc:
        raise ValueError("Invalid public key") from exc
    return key.public_key().export_key(format="DER")


def get_fingerprint(public_key: bytes) -> str:
    """Return the SHA-256 fingerprint of a public key as colon-separated hex."""
    digest = SHA256.new(_canonical_public_der(public_key)).hexdigest()
    return ":".join(digest[i : i + 2] for i in range(0, len(digest), 2))


def verify_fingerprint(public_key: bytes, expected: str) -> bool:
    """Return whether a public key matches an expected fingerprint.

    The comparison is constant time and case-insensitive, and accepts an
    expected value with or without colon separators. Any invalid key or
    non-string expected value returns False.
    """
    if not isinstance(expected, str):
        return False
    try:
        actual = get_fingerprint(public_key)
    except (ValueError, TypeError):
        return False

    def normalize(value: str) -> str:
        return value.replace(":", "").strip().lower()

    return compare_digest(normalize(actual), normalize(expected))

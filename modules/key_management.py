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
import math
import os
import re
import time
from contextlib import contextmanager
from contextvars import ContextVar
from hmac import compare_digest
from pathlib import Path
from tempfile import NamedTemporaryFile, TemporaryDirectory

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
_KEYSTORE_FORMAT = 2


_demo_directory = ContextVar("demo_directory", default=None)


@contextmanager
def temporary_keystore():
    """Isolate a demo without changing the server or other threads' paths."""
    with TemporaryDirectory() as directory:
        previous = _demo_directory.set(directory)
        try:
            yield
        finally:
            _demo_directory.reset(previous)


def _keystore_dir() -> Path:
    """Directory holding encrypted key files.

    Defaults to ``data/keys`` under the project, overridable with the
    SCS_KEYSTORE_DIR environment variable (used by tests). ``data/`` is in
    .gitignore, so stored keys are never committed.
    """
    override = _demo_directory.get() or os.environ.get("SCS_KEYSTORE_DIR")
    base = Path(override) if override else Path("data") / "keys"
    base.mkdir(parents=True, exist_ok=True)
    return base


def _key_path(name: str) -> Path:
    """Validate a portable and safe key filename."""
    if not isinstance(name, str) or not re.fullmatch(
        r"[A-Za-z0-9_-]{1,100}", name
    ):
        raise ValueError("Invalid key name")

    reserved = {"CON", "PRN", "AUX", "NUL"}
    reserved.update(f"COM{i}" for i in range(1, 10))
    reserved.update(f"LPT{i}" for i in range(1, 10))

    if name.upper() in reserved:
        raise ValueError("Reserved key name")

    return _keystore_dir() / f"{name}.json"


def _b64e(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _b64d(text: str) -> bytes:
    if not isinstance(text, str):
        raise ValueError("Invalid Base64 field")

    return base64.b64decode(text, validate=True)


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

def _metadata_bytes(record: dict) -> bytes:
    metadata = {
        "format": record["format"],
        "name": record["name"],
        "created_at": record["created_at"],
        "lifetime": record["lifetime"],
    }

    return json.dumps(
        metadata,
        sort_keys=True,
        separators=(",", ":"),
        allow_nan=False,
    ).encode("utf-8")

def save_key(name, key, password) -> None:
    """Store encrypted key material and authenticated metadata."""
    if not isinstance(key, (bytes, bytearray)):
        raise TypeError("key must be bytes")

    key = bytes(key)

    if not key:
        raise ValueError("key must not be empty")

    path = _key_path(name)
    salt = get_random_bytes(_STORAGE_SALT_BYTES)
    storage_key = _derive_storage_key(password, salt)

    record = {
        "format": _KEYSTORE_FORMAT,
        "name": name,
        "created_at": time.time(),
        "lifetime": _KEY_LIFETIME_SECONDS,
        "salt": _b64e(salt),
    }

    payload = {
        "metadata": _b64e(_metadata_bytes(record)),
        "key": _b64e(key),
    }

    plaintext = json.dumps(
        payload,
        separators=(",", ":"),
    ).encode("utf-8")

    sealed = aes_module.encrypt(plaintext, storage_key)

    record.update({
        "nonce": _b64e(sealed["nonce"]),
        "ciphertext": _b64e(sealed["ciphertext"]),
        "tag": _b64e(sealed["tag"]),
    })

    tmp_path = None

    try:
        with NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=path.parent,
            prefix=f".{name}-",
            suffix=".tmp",
            delete=False,
        ) as tmp:
            tmp_path = Path(tmp.name)
            json.dump(record, tmp)
            tmp.flush()
            os.fsync(tmp.fileno())

        os.replace(tmp_path, path)

    finally:
        if tmp_path is not None:
            tmp_path.unlink(missing_ok=True)

def _unique_fields(pairs):
    record = dict(pairs)
    if len(record) != len(pairs):
        raise ValueError("Duplicate key record field")
    return record


def _read_record(name) -> dict:
    path = _key_path(name)

    if not path.exists():
        raise FileNotFoundError(
            f"No stored key named {name!r}"
        )

    try:
        record = json.loads(
            path.read_text(encoding="utf-8"), object_pairs_hook=_unique_fields
        )
    except (ValueError, OSError, RecursionError) as exc:
        raise ValueError("Key file is corrupt") from exc

    required = {
        "format",
        "name",
        "created_at",
        "lifetime",
        "salt",
        "nonce",
        "ciphertext",
        "tag",
    }

    # Deep arrays may decode successfully or hit the JSON decoder's recursion limit.
    if not isinstance(record, dict):
        raise ValueError("Key file is corrupt")

    if set(record) != required:
        raise ValueError("Invalid key record fields")

    if (
        type(record["format"]) is not int
        or record["format"] != _KEYSTORE_FORMAT
    ):
        raise ValueError("Unrecognized key file format")

    if record["name"] != name:
        raise ValueError("Stored key name mismatch")

    created = record["created_at"]
    lifetime = record["lifetime"]

    if (
        type(created) not in (int, float)
        or not 0 <= created <= 253402300799
        or not math.isfinite(created)
    ):
        raise ValueError("Invalid creation time")

    if (
        type(lifetime) is not int
        or lifetime != _KEY_LIFETIME_SECONDS
    ):
        raise ValueError("Invalid key lifetime")

    return record


def _record_is_expired(record: dict) -> bool:
    return (
        time.time()
        >= record["created_at"] + record["lifetime"]
    )

def load_key(name, password) -> bytes:
    """Authenticate the record before returning key material."""
    record = _read_record(name)

    try:
        salt = _b64d(record["salt"])

        if len(salt) != _STORAGE_SALT_BYTES:
            raise ValueError("Invalid salt length")

        storage_key = _derive_storage_key(password, salt)

        sealed = {
            "nonce": _b64d(record["nonce"]),
            "ciphertext": _b64d(record["ciphertext"]),
            "tag": _b64d(record["tag"]),
        }

        plaintext = aes_module.decrypt(
            sealed,
            storage_key,
        )

        payload = json.loads(plaintext.decode("utf-8"))

        if (
            not isinstance(payload, dict)
            or set(payload) != {"metadata", "key"}
        ):
            raise ValueError("Invalid encrypted payload")

        authenticated_metadata = _b64d(
            payload["metadata"]
        )

        if not compare_digest(
            authenticated_metadata,
            _metadata_bytes(record),
        ):
            raise ValueError("Key metadata was modified")

        key = _b64d(payload["key"])

        if not key:
            raise ValueError("Empty stored key")

    except (ValueError, TypeError, KeyError) as exc:
        raise ValueError(
            "Wrong password or corrupted key file"
        ) from exc

    if _record_is_expired(record):
        raise ValueError(f"Key {name!r} has expired")

    return key

def rotate_key(name, password) -> bytes:
    """Rotate a stored 256-bit symmetric key."""
    current_key = load_key(name, password)

    if len(current_key) != _SESSION_KEY_BYTES:
        raise ValueError(
            "Only 256-bit symmetric keys can be rotated "
            "using this function"
        )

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


def verify_fingerprint(
    public_key: bytes,
    expected: str,
) -> bool:
    """Verify a trusted SHA-256 public key fingerprint."""
    if not isinstance(expected, str):
        return False

    normalized = expected.replace(":", "").strip().lower()

    if not re.fullmatch(r"[0-9a-f]{64}", normalized):
        return False

    try:
        actual = get_fingerprint(public_key)
        actual = actual.replace(":", "").lower()
    except (ValueError, TypeError):
        return False

    return compare_digest(actual, normalized)

def delete_key(name, password) -> None:
    """Authenticate and remove a stored key."""
    load_key(name, password)
    _key_path(name).unlink()

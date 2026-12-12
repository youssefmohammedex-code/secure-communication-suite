"""Hashing module: SHA-256 digests and HMAC-SHA256 message authentication.

Interface (docs/interfaces.md, Member 4):

    sha256(data: bytes) -> str
    hash_file(file_path: str) -> str
    generate_hmac(data: bytes, key: bytes) -> bytes
    verify_hmac(data: bytes, key: bytes, received_hmac: bytes) -> bool

SHA-256 detects accidental or malicious changes when the expected digest is
obtained over a trusted channel. HMAC-SHA256 also proves the data came from
someone holding the shared key, so the network layer uses it to authenticate
every packet. Tamper detection is done by comparing digests or calling
verify_hmac, which returns False if even one bit of the data changed.
"""

import hmac as _hmac
import os

from Crypto.Hash import HMAC, SHA256

HMAC_SIZE = 32
"""Length of an HMAC-SHA256 tag in bytes."""

_CHUNK_SIZE = 64 * 1024


def _require_bytes(value, name):
    if not isinstance(value, (bytes, bytearray, memoryview)):
        raise TypeError(f"{name} must be bytes, not {type(value).__name__}")


def _require_key(key):
    _require_bytes(key, "key")
    if len(key) == 0:
        raise ValueError("key must not be empty")


def sha256(data: bytes) -> str:
    """Return the SHA-256 digest of data as a 64-character hex string."""
    _require_bytes(data, "data")
    return SHA256.new(data).hexdigest()


def hash_file(file_path: str) -> str:
    """Return the SHA-256 hex digest of a file's contents.

    The file is read in chunks, so large files are not loaded into memory.
    Raises FileNotFoundError if the file does not exist and IsADirectoryError
    (or PermissionError on Windows) if the path is a directory.
    """
    if not isinstance(file_path, (str, os.PathLike)):
        raise TypeError(
            f"file_path must be a str or path, not {type(file_path).__name__}"
        )

    digest = SHA256.new()
    with open(file_path, "rb") as file:
        for chunk in iter(lambda: file.read(_CHUNK_SIZE), b""):
            digest.update(chunk)
    return digest.hexdigest()


def generate_hmac(data: bytes, key: bytes) -> bytes:
    """Return the 32-byte HMAC-SHA256 tag of data under key."""
    _require_bytes(data, "data")
    _require_key(key)
    return HMAC.new(bytes(key), bytes(data), digestmod=SHA256).digest()


def verify_hmac(data: bytes, key: bytes, received_hmac: bytes) -> bool:
    """Return True only if received_hmac is the correct tag for data and key.

    The comparison runs in constant time, so its duration does not reveal how
    many leading bytes of a forged tag were correct. A tag of the wrong type
    or length is treated as invalid and returns False. A missing or empty key
    is a programming error and raises, like generate_hmac.
    """
    _require_bytes(data, "data")
    _require_key(key)

    if not isinstance(received_hmac, (bytes, bytearray, memoryview)):
        return False
    if len(received_hmac) != HMAC_SIZE:
        return False

    expected = generate_hmac(data, key)
    return _hmac.compare_digest(expected, bytes(received_hmac))

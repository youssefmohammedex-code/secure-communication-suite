"""AES-256-GCM encryption for byte strings, files, and queued jobs."""

import os
import threading
from contextlib import contextmanager
from pathlib import Path
from queue import Queue
from tempfile import NamedTemporaryFile

from Crypto.Cipher import AES
from Crypto.Random import get_random_bytes


_KEY_SIZE = 32
_NONCE_SIZE = 12
_TAG_SIZE = 16
_CHUNK_SIZE = 1024 * 1024


def _validate_key(key: bytes) -> None:
    if not isinstance(key, bytes) or len(key) != _KEY_SIZE:
        raise ValueError("AES-256 requires a 32-byte key")


def _new_cipher(key: bytes, nonce: bytes):
    return AES.new(key, AES.MODE_GCM, nonce=nonce, mac_len=_TAG_SIZE)


def encrypt(plaintext: bytes, key: bytes) -> dict:
    """Return a fresh nonce, ciphertext, and authentication tag as bytes."""
    _validate_key(key)
    if not isinstance(plaintext, bytes):
        raise TypeError("Plaintext must be bytes")

    nonce = get_random_bytes(_NONCE_SIZE)
    ciphertext, tag = _new_cipher(key, nonce).encrypt_and_digest(plaintext)
    return {"nonce": nonce, "ciphertext": ciphertext, "tag": tag}


def decrypt(encrypted_data: dict, key: bytes) -> bytes:
    """Return plaintext after tag verification or raise ValueError."""
    _validate_key(key)
    if not isinstance(encrypted_data, dict):
        raise ValueError("Encrypted data must be a dictionary")

    nonce = encrypted_data.get("nonce")
    ciphertext = encrypted_data.get("ciphertext")
    tag = encrypted_data.get("tag")
    if not isinstance(nonce, bytes) or len(nonce) != _NONCE_SIZE:
        raise ValueError("GCM nonce must be 12 bytes")
    if not isinstance(ciphertext, bytes):
        raise ValueError("Ciphertext must be bytes")
    if not isinstance(tag, bytes) or len(tag) != _TAG_SIZE:
        raise ValueError("GCM tag must be 16 bytes")

    return _new_cipher(key, nonce).decrypt_and_verify(ciphertext, tag)


@contextmanager
def _atomic_output(output_path):
    """Publish a completed file, discarding staged output on failure."""
    output_path = Path(output_path)
    with NamedTemporaryFile(dir=output_path.parent, delete=False) as staged:
        temporary_path = Path(staged.name)
        try:
            yield staged
            staged.close()
            os.replace(temporary_path, output_path)
        finally:
            staged.close()
            temporary_path.unlink(missing_ok=True)


def encrypt_file(input_path, output_path, key):
    """Write a binary file as nonce || ciphertext || tag."""
    _validate_key(key)
    nonce = get_random_bytes(_NONCE_SIZE)
    cipher = _new_cipher(key, nonce)

    with _atomic_output(output_path) as destination, open(input_path, "rb") as source:
        destination.write(nonce)
        for chunk in iter(lambda: source.read(_CHUNK_SIZE), b""):
            destination.write(cipher.encrypt(chunk))
        destination.write(cipher.digest())


def decrypt_file(input_path, output_path, key):
    """Verify a file's tag before publishing plaintext at the output path."""
    _validate_key(key)

    with _atomic_output(output_path) as destination, open(input_path, "rb") as source:
        file_size = source.seek(0, os.SEEK_END)
        remaining = file_size - _NONCE_SIZE - _TAG_SIZE
        if remaining < 0:
            raise ValueError("Encrypted file is truncated")

        source.seek(0)
        nonce = source.read(_NONCE_SIZE)
        if len(nonce) != _NONCE_SIZE:
            raise ValueError("Encrypted file is truncated")
        cipher = _new_cipher(key, nonce)

        while remaining:
            chunk = source.read(min(remaining, _CHUNK_SIZE))
            if not chunk:
                raise ValueError("Encrypted file is truncated")
            destination.write(cipher.decrypt(chunk))
            remaining -= len(chunk)

        tag = source.read(_TAG_SIZE)
        if len(tag) != _TAG_SIZE or source.read(1):
            raise ValueError("Invalid encrypted file length")
        cipher.verify(tag)


class EncryptionWorker(threading.Thread):
    """Encrypt queued byte strings with a shared key.

    Each job yields the same dictionary as encrypt(), or its exception on
    failure. Put None on the input queue to stop after previously queued jobs.
    """

    def __init__(self, input_queue: Queue, output_queue: Queue, key: bytes):
        _validate_key(key)
        super().__init__(daemon=True)
        self._input_queue = input_queue
        self._output_queue = output_queue
        self._key = key

    def run(self) -> None:
        while True:
            plaintext = self._input_queue.get()
            try:
                if plaintext is None:
                    return
                try:
                    result = encrypt(plaintext, self._key)
                except (TypeError, ValueError) as error:
                    result = error.with_traceback(None)
                self._output_queue.put(result)
            finally:
                self._input_queue.task_done()

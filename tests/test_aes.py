from queue import Queue

import pytest

from modules.aes_module import (
    EncryptionWorker,
    decrypt,
    decrypt_file,
    encrypt,
    encrypt_file,
)

KEY = bytes(range(32))
OTHER_KEY = bytes(reversed(KEY))


def _flip_first_byte(data):
    return bytes([data[0] ^ 1]) + data[1:]


@pytest.mark.parametrize("message", [b"", b"hello", bytes(range(256))])
def test_message_round_trip_and_fresh_nonce(message):
    encrypted = encrypt(message, KEY)
    assert set(encrypted) == {"nonce", "ciphertext", "tag"}
    assert all(isinstance(value, bytes) for value in encrypted.values())
    assert len(encrypted["nonce"]) == 12
    assert len(encrypted["tag"]) == 16
    assert len(encrypted["ciphertext"]) == len(message)
    assert encrypted["nonce"] != encrypt(message, KEY)["nonce"]
    assert decrypt(encrypted, KEY) == message


def test_decrypts_known_aes_256_gcm_vector():
    encrypted = {
        "nonce": bytes(12),
        "ciphertext": bytes.fromhex("cea7403d4d606b6e074ec5d3baf39d18"),
        "tag": bytes.fromhex("d0d1c8a799996bf0265b98b5d48ab919"),
    }
    assert decrypt(encrypted, bytes(32)) == bytes(16)


@pytest.mark.parametrize("field", ["nonce", "ciphertext", "tag"])
def test_rejects_tampered_message(field):
    encrypted = encrypt(b"payload", KEY)
    encrypted[field] = _flip_first_byte(encrypted[field])

    with pytest.raises(ValueError):
        decrypt(encrypted, KEY)


@pytest.mark.parametrize(
    "changes",
    [{"nonce": b"short"}, {"tag": bytes(15)}, {"ciphertext": "plaintext"}],
)
def test_rejects_malformed_encrypted_data(changes):
    encrypted = encrypt(b"payload", KEY)
    with pytest.raises(ValueError):
        decrypt({**encrypted, **changes}, KEY)


def test_rejects_missing_tag():
    encrypted = encrypt(b"payload", KEY)
    del encrypted["tag"]
    with pytest.raises(ValueError):
        decrypt(encrypted, KEY)


def test_rejects_incorrect_keys():
    encrypted = encrypt(b"payload", KEY)
    with pytest.raises(ValueError):
        decrypt(encrypted, OTHER_KEY)
    with pytest.raises(ValueError):
        encrypt(b"payload", bytes(16))
    with pytest.raises(ValueError):
        decrypt(encrypted, bytes(24))


@pytest.mark.parametrize("size", [0, 256, 1024 * 1024 + 13])
def test_file_round_trip(tmp_path, size):
    plaintext = (bytes(range(256)) * (size // 256 + 1))[:size]
    original = tmp_path / "original"
    encrypted = tmp_path / "encrypted"
    restored = tmp_path / "restored"
    original.write_bytes(plaintext)

    assert encrypt_file(original, encrypted, KEY) is None
    assert encrypted.stat().st_size == size + 12 + 16
    assert decrypt_file(encrypted, restored, KEY) is None
    assert restored.read_bytes() == plaintext


@pytest.mark.parametrize("failure", ["modified", "wrong key", "truncated"])
def test_file_failure_preserves_destination(tmp_path, failure):
    original = tmp_path / "original"
    encrypted = tmp_path / "encrypted"
    restored = tmp_path / "restored"
    original.write_bytes(b"file contents")
    restored.write_bytes(b"existing file")
    encrypt_file(original, encrypted, KEY)
    if failure == "modified":
        data = encrypted.read_bytes()
        encrypted.write_bytes(data[:12] + _flip_first_byte(data[12:]))
    elif failure == "truncated":
        encrypted.write_bytes(encrypted.read_bytes()[:27])

    key = OTHER_KEY if failure == "wrong key" else KEY
    with pytest.raises(ValueError):
        decrypt_file(encrypted, restored, key)
    assert restored.read_bytes() == b"existing file"
    assert set(tmp_path.iterdir()) == {original, encrypted, restored}


def test_worker_processes_jobs_in_order_and_stops():
    jobs, results = Queue(), Queue()
    worker = EncryptionWorker(jobs, results, KEY)
    worker.start()
    try:
        jobs.put(b"first message")
        jobs.put("invalid job")
        jobs.put(b"second message")

        assert decrypt(results.get(timeout=5), KEY) == b"first message"
        assert isinstance(results.get(timeout=5), TypeError)
        assert decrypt(results.get(timeout=5), KEY) == b"second message"
    finally:
        jobs.put(None)
        worker.join(timeout=5)
    assert not worker.is_alive()

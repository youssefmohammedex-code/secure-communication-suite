"""Tests for modules/hashing_module.py (Member 4).

Covers the interface in docs/interfaces.md: published test vectors, file
hashing, HMAC generation and verification, tamper detection and input
validation.
"""

import hashlib
import hmac

import pytest

from modules.hashing_module import (
    HMAC_SIZE,
    generate_hmac,
    hash_file,
    sha256,
    verify_hmac,
)

KEY = b"k" * 32
MESSAGE = b"transfer 100 EGP to account 42"


# --- SHA-256: published test vectors (FIPS 180-2 examples) -----------------

@pytest.mark.parametrize(
    "data, expected",
    [
        (b"", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"),
        (b"abc", "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"),
        (
            b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1",
        ),
        (b"a" * 1_000_000, "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"),
    ],
    ids=["empty", "abc", "448-bit", "million-a"],
)
def test_sha256_known_vectors(data, expected):
    assert sha256(data) == expected


def test_sha256_returns_lowercase_hex_string():
    digest = sha256(MESSAGE)
    assert isinstance(digest, str)
    assert len(digest) == 64
    assert digest == digest.lower()
    int(digest, 16)  # raises if not hex


def test_sha256_matches_standard_library():
    assert sha256(MESSAGE) == hashlib.sha256(MESSAGE).hexdigest()


def test_sha256_one_bit_change_changes_digest():
    flipped = bytes([MESSAGE[0] ^ 0x01]) + MESSAGE[1:]
    assert sha256(flipped) != sha256(MESSAGE)


def test_sha256_accepts_bytearray():
    assert sha256(bytearray(b"abc")) == sha256(b"abc")


@pytest.mark.parametrize("bad", ["abc", None, 123, ["a"]])
def test_sha256_rejects_non_bytes(bad):
    with pytest.raises(TypeError):
        sha256(bad)


# --- File hashing ----------------------------------------------------------

def test_hash_file_matches_sha256_of_contents(tmp_path):
    path = tmp_path / "message.txt"
    path.write_bytes(MESSAGE)
    assert hash_file(str(path)) == sha256(MESSAGE)


def test_hash_file_empty_file(tmp_path):
    path = tmp_path / "empty.bin"
    path.write_bytes(b"")
    assert hash_file(str(path)) == sha256(b"")


def test_hash_file_spanning_many_chunks(tmp_path):
    # Not a multiple of the 64 KiB chunk size, to exercise the final short read.
    data = bytes(range(256)) * 1025 + b"tail"
    path = tmp_path / "large.bin"
    path.write_bytes(data)
    assert hash_file(str(path)) == hashlib.sha256(data).hexdigest()


def test_hash_file_accepts_path_object(tmp_path):
    path = tmp_path / "message.txt"
    path.write_bytes(MESSAGE)
    assert hash_file(path) == sha256(MESSAGE)


def test_hash_file_detects_tampered_file(tmp_path):
    path = tmp_path / "report.pdf"
    path.write_bytes(MESSAGE)
    original = hash_file(str(path))

    tampered = bytearray(MESSAGE)
    tampered[-1] ^= 0x01
    path.write_bytes(bytes(tampered))

    assert hash_file(str(path)) != original


def test_hash_file_missing_file_raises(tmp_path):
    with pytest.raises(FileNotFoundError):
        hash_file(str(tmp_path / "does-not-exist"))


def test_hash_file_rejects_non_path():
    with pytest.raises(TypeError):
        hash_file(b"not-a-path")


# --- HMAC-SHA256: RFC 4231 test vectors ------------------------------------

@pytest.mark.parametrize(
    "key, data, expected",
    [
        (
            b"\x0b" * 20,
            b"Hi There",
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7",
        ),
        (
            b"Jefe",
            b"what do ya want for nothing?",
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843",
        ),
        (
            b"\xaa" * 131,
            b"Test Using Larger Than Block-Size Key - Hash Key First",
            "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54",
        ),
    ],
    ids=["rfc4231-case1", "rfc4231-case2", "rfc4231-case6-long-key"],
)
def test_generate_hmac_rfc4231_vectors(key, data, expected):
    assert generate_hmac(data, key).hex() == expected


def test_generate_hmac_returns_32_bytes():
    tag = generate_hmac(MESSAGE, KEY)
    assert isinstance(tag, bytes)
    assert len(tag) == HMAC_SIZE == 32


def test_generate_hmac_matches_standard_library():
    expected = hmac.new(KEY, MESSAGE, hashlib.sha256).digest()
    assert generate_hmac(MESSAGE, KEY) == expected


def test_generate_hmac_is_deterministic():
    assert generate_hmac(MESSAGE, KEY) == generate_hmac(MESSAGE, KEY)


def test_generate_hmac_depends_on_key():
    assert generate_hmac(MESSAGE, KEY) != generate_hmac(MESSAGE, b"x" * 32)


def test_generate_hmac_allows_empty_data():
    assert len(generate_hmac(b"", KEY)) == HMAC_SIZE


def test_generate_hmac_rejects_empty_key():
    with pytest.raises(ValueError):
        generate_hmac(MESSAGE, b"")


@pytest.mark.parametrize(
    "data, key",
    [("text", KEY), (MESSAGE, "text-key"), (None, KEY), (MESSAGE, None)],
    ids=["str-data", "str-key", "none-data", "none-key"],
)
def test_generate_hmac_rejects_non_bytes(data, key):
    with pytest.raises(TypeError):
        generate_hmac(data, key)


# --- HMAC verification and tamper detection --------------------------------

def test_verify_hmac_accepts_valid_tag():
    tag = generate_hmac(MESSAGE, KEY)
    assert verify_hmac(MESSAGE, KEY, tag) is True


def test_verify_hmac_rejects_modified_message():
    tag = generate_hmac(MESSAGE, KEY)
    tampered = MESSAGE.replace(b"100", b"900")
    assert verify_hmac(tampered, KEY, tag) is False


@pytest.mark.parametrize("position", [0, 15, 31])
def test_verify_hmac_rejects_one_flipped_bit_in_tag(position):
    tag = bytearray(generate_hmac(MESSAGE, KEY))
    tag[position] ^= 0x01
    assert verify_hmac(MESSAGE, KEY, bytes(tag)) is False


def test_verify_hmac_rejects_wrong_key():
    tag = generate_hmac(MESSAGE, KEY)
    assert verify_hmac(MESSAGE, b"x" * 32, tag) is False


def test_verify_hmac_rejects_tag_from_other_message():
    other_tag = generate_hmac(b"a different message", KEY)
    assert verify_hmac(MESSAGE, KEY, other_tag) is False


@pytest.mark.parametrize(
    "bad_tag",
    [b"", b"\x00" * 31, b"\x00" * 33, "a" * 32, None, 12345],
    ids=["empty", "short", "long", "str", "none", "int"],
)
def test_verify_hmac_rejects_malformed_tag(bad_tag):
    assert verify_hmac(MESSAGE, KEY, bad_tag) is False


def test_verify_hmac_rejects_truncated_valid_tag():
    tag = generate_hmac(MESSAGE, KEY)
    assert verify_hmac(MESSAGE, KEY, tag[:16]) is False


def test_verify_hmac_rejects_empty_key():
    tag = generate_hmac(MESSAGE, KEY)
    with pytest.raises(ValueError):
        verify_hmac(MESSAGE, b"", tag)


def test_verify_hmac_uses_constant_time_compare(monkeypatch):
    import modules.hashing_module as hashing_module

    calls = []
    real_compare = hashing_module._hmac.compare_digest

    def spy(a, b):
        calls.append((a, b))
        return real_compare(a, b)

    monkeypatch.setattr(hashing_module._hmac, "compare_digest", spy)
    verify_hmac(MESSAGE, KEY, generate_hmac(MESSAGE, KEY))
    assert len(calls) == 1


# --- How the network layer will use it --------------------------------------

def test_packet_authentication_round_trip():
    from network.security_utils import get_authenticated_data

    packet = {"type": "message", "counter": 7, "ciphertext": "c2VjcmV0"}
    packet["hmac"] = generate_hmac(get_authenticated_data(packet), KEY).hex()

    received_tag = bytes.fromhex(packet["hmac"])
    assert verify_hmac(get_authenticated_data(packet), KEY, received_tag)

    packet["counter"] = 8  # attacker replays with a bumped counter
    assert not verify_hmac(get_authenticated_data(packet), KEY, received_tag)

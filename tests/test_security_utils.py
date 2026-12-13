
import pytest

from network.security_utils import (
    canonical_json,
    decode_bytes,
    encode_bytes,
    get_authenticated_data,
)


def test_base64_round_trip():
    original = b"Cryptography Project"

    encoded = encode_bytes(original)

    assert decode_bytes(encoded) == original


def test_binary_data():
    original = bytes(range(256))

    assert decode_bytes(encode_bytes(original)) == original


def test_empty_data():
    assert decode_bytes(encode_bytes(b"")) == b""


def test_invalid_base64():
    with pytest.raises(ValueError):
        decode_bytes("Invalid@@@Base64")


def test_invalid_input_type():
    with pytest.raises(TypeError):
        encode_bytes("Not bytes")


def test_canonical_json():
    packet1 = {"counter": 1, "type": "message"}
    packet2 = {"type": "message", "counter": 1}

    assert canonical_json(packet1) == canonical_json(packet2)


def test_hmac_exclusion():
    packet = {
        "type": "message",
        "counter": 1,
        "ciphertext": "abc",
        "hmac": "example"
    }

    expected = {
        "type": "message",
        "counter": 1,
        "ciphertext": "abc"
    }

    assert get_authenticated_data(packet) == canonical_json(expected)


def test_modified_packet():
    packet1 = {"counter": 1, "ciphertext": "abc"}
    packet2 = {"counter": 1, "ciphertext": "xyz"}

    assert canonical_json(packet1) != canonical_json(packet2)

def test_decode_invalid_input_type():
    with pytest.raises(TypeError):
        decode_bytes(123)


def test_canonical_json_invalid_input():
    with pytest.raises(TypeError):
        canonical_json(["not", "a", "dictionary"])
"""Tests for Member 3's public-key cryptosystem."""

import pytest
from Crypto.PublicKey import RSA

from modules import aes_module, rsa_module


@pytest.fixture(scope="module")
def key_pair():
    return rsa_module.generate_key_pair()


@pytest.fixture(scope="module")
def other_key_pair():
    return rsa_module.generate_key_pair()


def test_generate_pem_key_pair(key_pair):
    private_pem, public_pem = key_pair
    assert private_pem.startswith(b"-----BEGIN PRIVATE KEY-----")
    assert public_pem.startswith(b"-----BEGIN PUBLIC KEY-----")
    private_key = RSA.import_key(private_pem)
    public_key = RSA.import_key(public_pem)
    assert private_key.has_private()
    assert not public_key.has_private()
    assert public_key.size_in_bits() == 2048
    assert private_key.public_key() == public_key


@pytest.mark.parametrize("message", [b"", b"\x00binary\xff", b"x" * 190])
def test_oaep_round_trip(key_pair, message):
    private_key, public_key = key_pair
    ciphertext = rsa_module.encrypt(message, public_key)
    assert len(ciphertext) == 256
    assert rsa_module.decrypt(ciphertext, private_key) == message


def test_oaep_rejects_oversized_plaintext(key_pair):
    _, public_key = key_pair
    with pytest.raises(ValueError):
        rsa_module.encrypt(b"x" * 191, public_key)


def test_oaep_rejects_wrong_private_key(key_pair, other_key_pair):
    _, public_key = key_pair
    wrong_private_key, _ = other_key_pair
    ciphertext = rsa_module.encrypt(b"session key material", public_key)
    with pytest.raises(ValueError):
        rsa_module.decrypt(ciphertext, wrong_private_key)


def test_oaep_rejects_invalid_ciphertext(key_pair):
    private_key, public_key = key_pair
    ciphertext = rsa_module.encrypt(b"session key material", public_key)
    corrupted = ciphertext[:-1] + bytes([ciphertext[-1] ^ 1])
    for invalid in (ciphertext[:-1], corrupted):
        with pytest.raises(ValueError):
            rsa_module.decrypt(invalid, private_key)


def test_pss_rejects_modified_message_signature_and_wrong_key(
    key_pair, other_key_pair
):
    private_key, public_key = key_pair
    _, wrong_public_key = other_key_pair
    message = b"authentication challenge"
    signature = rsa_module.sign(message, private_key)
    corrupted = signature[:-1] + bytes([signature[-1] ^ 1])
    assert rsa_module.verify(message, signature, public_key)
    assert not rsa_module.verify(message + b"!", signature, public_key)
    assert not rsa_module.verify(message, corrupted, public_key)
    assert not rsa_module.verify(message, b"", public_key)
    assert not rsa_module.verify(message, signature, wrong_public_key)
    assert not rsa_module.verify(message, signature, b"invalid key")


def test_private_operations_require_private_key(key_pair):
    _, public_key = key_pair
    with pytest.raises(ValueError):
        rsa_module.decrypt(b"ciphertext", public_key)
    with pytest.raises(ValueError):
        rsa_module.sign(b"message", public_key)


@pytest.fixture
def require_aes():
    if not (hasattr(aes_module, "encrypt") and hasattr(aes_module, "decrypt")):
        pytest.skip("Requires the Member 2 AES-GCM module")


def test_hybrid_round_trip_with_fresh_aes_keys(require_aes, key_pair):
    private_key, public_key = key_pair
    message = bytes(range(256)) * 16
    first = rsa_module.hybrid_encrypt(message, public_key)
    second = rsa_module.hybrid_encrypt(message, public_key)
    assert set(first) == {"wrapped_key", "nonce", "ciphertext", "tag"}
    assert rsa_module.hybrid_decrypt(first, private_key) == message
    assert rsa_module.hybrid_decrypt(second, private_key) == message
    first_key = rsa_module.decrypt(first["wrapped_key"], private_key)
    second_key = rsa_module.decrypt(second["wrapped_key"], private_key)
    assert len(first_key) == len(second_key) == 32
    assert first_key != second_key


@pytest.mark.parametrize("field", ["wrapped_key", "nonce", "ciphertext", "tag"])
def test_hybrid_rejects_tampered_fields(require_aes, key_pair, field):
    private_key, public_key = key_pair
    packet = rsa_module.hybrid_encrypt(b"message", public_key)
    value = packet[field]
    packet[field] = bytes([value[0] ^ 1]) + value[1:]
    with pytest.raises(ValueError):
        rsa_module.hybrid_decrypt(packet, private_key)


@pytest.mark.parametrize(
    "packet",
    [
        {},
        {"wrapped_key": b"", "nonce": "text", "ciphertext": b"", "tag": b""},
        {"wrapped_key": b"", "nonce": b"x" * 12, "ciphertext": b"", "tag": b"x"},
    ],
)
def test_hybrid_rejects_malformed_packets(packet, key_pair):
    private_key, _ = key_pair
    with pytest.raises(ValueError, match="hybrid packet|fields|length"):
        rsa_module.hybrid_decrypt(packet, private_key)


def test_hybrid_rejects_wrapped_key_of_wrong_size(key_pair):
    private_key, public_key = key_pair
    packet = {
        "wrapped_key": rsa_module.encrypt(b"x" * 16, public_key),
        "nonce": b"x" * 12,
        "ciphertext": b"",
        "tag": b"x" * 16,
    }
    with pytest.raises(ValueError, match="AES-256 key length"):
        rsa_module.hybrid_decrypt(packet, private_key)

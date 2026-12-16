
"""Independent security tests for the secure communication channel."""

import secrets
import socket

import pytest

from modules import hashing_module
from network.protocol import receive_packet, send_packet
from network.secure_channel import SecureChannel, SecureChannelError
from network.security_utils import (
    decode_bytes,
    encode_bytes,
    get_authenticated_data,
)


@pytest.fixture
def channels():
    """Create connected client and server channels."""

    client_socket, server_socket = socket.socketpair()

    client_socket.settimeout(3)
    server_socket.settimeout(3)

    keys = [secrets.token_bytes(32) for _ in range(4)]

    client = SecureChannel(
        client_socket,
        "test-session",
        keys[0],
        keys[1],
        keys[2],
        keys[3],
    )

    server = SecureChannel(
        server_socket,
        "test-session",
        keys[2],
        keys[3],
        keys[0],
        keys[1],
    )

    try:
        yield client, server

    finally:
        client_socket.close()
        server_socket.close()


def flip_byte(encoded):
    """Modify one byte while preserving valid Base64."""

    data = bytearray(decode_bytes(encoded))
    data[0] ^= 1
    return encode_bytes(bytes(data))


@pytest.mark.parametrize(
    "message",
    [
        "",
        "Hello Server",
        "مرحبا",
        "Hello 🔐",
        "A" * 100_000,
    ],
)
def test_message_round_trip(channels, message):
    client, server = channels

    client.send(message)

    assert server.receive() == message


def test_bidirectional_communication(channels):
    client, server = channels

    client.send("Client message")
    assert server.receive() == "Client message"

    server.send("Server response")
    assert client.receive() == "Server response"


def test_multiple_messages(channels):
    client, server = channels

    for index in range(10):
        message = f"Message {index}"

        client.send(message)

        assert server.receive() == message

    assert client.replay_protection.send_counter == 10
    assert server.replay_protection.receive_counter == 10


def test_independent_direction_counters(channels):
    client, server = channels

    client.send("First")
    server.receive()

    client.send("Second")
    server.receive()

    server.send("Reply")
    client.receive()

    assert client.replay_protection.send_counter == 2
    assert client.replay_protection.receive_counter == 1


def test_wire_packet_contains_no_plaintext(channels):
    client, server = channels

    message = "Confidential test message"

    client.send(message)

    packet = receive_packet(server.sock)

    assert message not in str(packet)
    assert packet["type"] == "secure_message"
    assert server.decrypt_message(packet) == message


def test_fresh_nonce(channels):
    client, _ = channels

    first = client.encrypt_message("Same message")
    second = client.encrypt_message("Same message")

    assert first["nonce"] != second["nonce"]
    assert first["ciphertext"] != second["ciphertext"]


@pytest.mark.parametrize(
    "field",
    ["nonce", "ciphertext", "tag", "hmac"],
)
def test_tampered_binary_fields(channels, field):
    client, server = channels

    packet = client.encrypt_message("Original message")
    packet[field] = flip_byte(packet[field])

    with pytest.raises(SecureChannelError):
        server.decrypt_message(packet)

    assert server.replay_protection.receive_counter == 0


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("type", "plaintext"),
        ("session_id", "different-session"),
        ("counter", 2),
        ("counter", True),
        ("counter", 0),
        ("counter", -1),
        ("counter", "1"),
    ],
)
def test_tampered_metadata(channels, field, value):
    client, server = channels

    packet = client.encrypt_message("Original message")
    packet[field] = value

    with pytest.raises(SecureChannelError):
        server.decrypt_message(packet)

    assert server.replay_protection.receive_counter == 0


@pytest.mark.parametrize(
    "field",
    [
        "type",
        "session_id",
        "counter",
        "nonce",
        "ciphertext",
        "tag",
        "hmac",
    ],
)
def test_missing_fields(channels, field):
    client, server = channels

    packet = client.encrypt_message("Original message")
    del packet[field]

    with pytest.raises(SecureChannelError):
        server.decrypt_message(packet)


def test_unexpected_field(channels):
    client, server = channels

    packet = client.encrypt_message("Original message")
    packet["unexpected"] = "extra value"

    with pytest.raises(SecureChannelError):
        server.decrypt_message(packet)


def test_replay_rejected(channels):
    client, server = channels

    packet = client.encrypt_message("Original message")

    assert server.decrypt_message(packet) == "Original message"

    with pytest.raises(SecureChannelError):
        server.decrypt_message(packet)

    assert server.replay_protection.receive_counter == 1


def test_out_of_order_packet_rejected(channels):
    client, server = channels

    first = client.encrypt_message("First")
    second = client.encrypt_message("Second")

    with pytest.raises(SecureChannelError):
        server.decrypt_message(second)

    assert server.decrypt_message(first) == "First"
    assert server.decrypt_message(second) == "Second"


def test_invalid_hmac_does_not_consume_counter(channels):
    client, server = channels

    packet = client.encrypt_message("Original message")

    tampered = packet.copy()
    tampered["hmac"] = flip_byte(tampered["hmac"])

    with pytest.raises(SecureChannelError):
        server.decrypt_message(tampered)

    assert server.replay_protection.receive_counter == 0
    assert server.decrypt_message(packet) == "Original message"


def test_aes_tag_checked_even_with_valid_hmac(channels):
    client, server = channels

    packet = client.encrypt_message("Original message")

    packet["tag"] = flip_byte(packet["tag"])

    # Simulate an invalid AES packet with a correctly calculated HMAC.
    packet["hmac"] = encode_bytes(
        hashing_module.generate_hmac(
            get_authenticated_data(packet),
            client.send_hmac_key,
        )
    )

    with pytest.raises(SecureChannelError):
        server.decrypt_message(packet)

    assert server.replay_protection.receive_counter == 0


def test_wrong_hmac_key(channels):
    client, server = channels

    packet = client.encrypt_message("Original message")

    server.receive_hmac_key = secrets.token_bytes(32)

    with pytest.raises(SecureChannelError):
        server.decrypt_message(packet)


def test_wrong_aes_key(channels):
    client, server = channels

    packet = client.encrypt_message("Original message")

    server.receive_aes_key = secrets.token_bytes(32)

    with pytest.raises(SecureChannelError):
        server.decrypt_message(packet)


def test_invalid_base64(channels):
    client, server = channels

    packet = client.encrypt_message("Original message")
    packet["hmac"] = "!!!invalid!!!"

    with pytest.raises(SecureChannelError):
        server.decrypt_message(packet)


def test_invalid_packet_type(channels):
    _, server = channels

    with pytest.raises(SecureChannelError):
        server.decrypt_message("Not a dictionary")


def test_plaintext_packet_rejected(channels):
    client, server = channels

    send_packet(
        client.sock,
        {"type": "message", "message": "Unencrypted"},
    )

    with pytest.raises(SecureChannelError):
        server.receive()

    with pytest.raises(SecureChannelError):
        server.receive()


def test_reflected_packet_rejected(channels):
    client, _ = channels

    packet = client.encrypt_message("Client message")

    with pytest.raises(SecureChannelError):
        client.decrypt_message(packet)


def test_invalid_message_type(channels):
    client, _ = channels

    with pytest.raises(TypeError):
        client.encrypt_message(b"Not text")


def test_oversized_message(channels):
    client, _ = channels

    message = "A" * (SecureChannel.MAX_MESSAGE_SIZE + 1)

    with pytest.raises(SecureChannelError):
        client.encrypt_message(message)

    assert client.replay_protection.send_counter == 0


def test_duplicate_keys_rejected():
    key = secrets.token_bytes(32)

    with pytest.raises(ValueError):
        SecureChannel(None, "session", key, key, key, key)


def test_invalid_key_length_rejected():
    keys = [secrets.token_bytes(32) for _ in range(3)]

    with pytest.raises(ValueError):
        SecureChannel(None, "session", b"short", *keys)


@pytest.mark.parametrize("session_id", ["", None, "A" * 129])
def test_invalid_session_id(session_id):
    keys = [secrets.token_bytes(32) for _ in range(4)]

    with pytest.raises(ValueError):
        SecureChannel(None, session_id, *keys)


def test_messages_use_no_rsa(channels, monkeypatch):
    """NFR-P3: after the handshake, sending and receiving never touches RSA."""

    from Crypto.Cipher import PKCS1_OAEP
    from Crypto.PublicKey import RSA
    from Crypto.Signature import pss

    from modules import rsa_module

    def forbidden(*args, **kwargs):
        raise AssertionError("RSA used while exchanging messages")

    for name in ("generate_key_pair", "encrypt", "decrypt", "sign", "verify",
                 "hybrid_encrypt", "hybrid_decrypt"):
        monkeypatch.setattr(rsa_module, name, forbidden)
    monkeypatch.setattr(PKCS1_OAEP, "new", forbidden)
    monkeypatch.setattr(pss, "new", forbidden)
    monkeypatch.setattr(RSA, "import_key", forbidden)
    monkeypatch.setattr(RSA, "generate", forbidden)

    client, server = channels
    for text in ("hello", "مرحبا", "x" * 1024):
        assert server.decrypt_message(client.encrypt_message(text)) == text
        assert client.decrypt_message(server.encrypt_message(text)) == text
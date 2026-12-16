
"""Integration and security tests for the encrypted TCP server."""

import json
import secrets
import socket
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager, suppress

import pytest

from modules import authentication, key_management, rsa_module
from network import handshake
from network.handshake import HandshakeError, client_handshake
from network.protocol import receive_packet, send_packet
from network.security_utils import decode_bytes, encode_bytes
from network.server import (
    MAX_MESSAGE_BYTES,
    handle_client,
)


@pytest.fixture(scope="module")
def identity():
    """Create an isolated RSA server identity."""

    private_key, public_key = rsa_module.generate_key_pair()

    fingerprint = key_management.get_fingerprint(public_key)

    return private_key, public_key, fingerprint


@pytest.fixture(autouse=True)
def short_handshake_timeout(monkeypatch):
    """Isolate the account store and bound handshake waiting time."""
    monkeypatch.setattr(authentication, "_store", authentication._Store())

    monkeypatch.setattr(
        handshake,
        "HANDSHAKE_TIMEOUT",
        3.0,
    )


@contextmanager
def tcp_connection(identity):
    """Run the server handler using a real localhost TCP socket."""

    private_key, public_key, _ = identity

    with socket.socket(
        socket.AF_INET,
        socket.SOCK_STREAM,
    ) as listener:

        # Port zero requests an available port automatically.
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        listener.settimeout(5)

        address = listener.getsockname()

        with socket.create_connection(
            address,
            timeout=5,
        ) as client_socket:

            server_socket, client_address = listener.accept()

            with server_socket, ThreadPoolExecutor(
                max_workers=1
            ) as executor:

                future = executor.submit(
                    handle_client,
                    server_socket,
                    client_address,
                    private_key,
                    public_key,
                )

                try:
                    yield client_socket, future

                finally:
                    with suppress(OSError):
                        client_socket.shutdown(
                            socket.SHUT_RDWR
                        )

                    client_socket.close()

                    future.result(timeout=5)


def send_request(channel, packet):
    """Send an encrypted JSON request."""

    channel.send(
        json.dumps(
            packet,
            ensure_ascii=False,
        )
    )


def receive_response(channel):
    """Receive and decode an encrypted JSON response."""

    return json.loads(channel.receive())


def open_secure_channel(client_socket, identity):
    """Perform the handshake and verify the encrypted welcome."""

    _, _, fingerprint = identity

    channel = client_handshake(
        client_socket,
        fingerprint,
    )

    welcome = receive_response(channel)

    assert welcome == {
        "type": "welcome",
        "message": "Secure connection established",
    }

    credentials = {"username": secrets.token_hex(12), "password": secrets.token_hex(12)}
    for kind in ("register", "login"):
        send_request(channel, {"type": kind, **credentials})
        assert receive_response(channel) == {"type": kind + "_result", "message": "ok"}
    return channel


def assert_connection_closed(client_socket):
    """Verify that the server closed the connection."""

    with pytest.raises(ConnectionError):
        receive_packet(client_socket)


def test_secure_welcome(identity):
    with tcp_connection(identity) as (client_socket, _):
        _, _, fingerprint = identity

        channel = client_handshake(
            client_socket,
            fingerprint,
        )

        welcome = receive_response(channel)

        assert welcome == {
            "type": "welcome",
            "message": "Secure connection established",
        }


def test_encrypted_echo(identity):
    with tcp_connection(identity) as (client_socket, _):
        channel = open_secure_channel(
            client_socket,
            identity,
        )

        send_request(
            channel,
            {
                "type": "message",
                "message": "Hello server",
            },
        )

        response = receive_response(channel)

        assert response == {
            "type": "response",
            "message": "Server received: Hello server",
        }


def test_multiple_encrypted_messages(identity):
    with tcp_connection(identity) as (client_socket, _):
        channel = open_secure_channel(
            client_socket,
            identity,
        )

        for index in range(10):
            message = f"Secure message {index}"

            send_request(
                channel,
                {
                    "type": "message",
                    "message": message,
                },
            )

            response = receive_response(channel)

            assert response == {
                "type": "response",
                "message": f"Server received: {message}",
            }


def test_unicode_message(identity):
    with tcp_connection(identity) as (client_socket, _):
        channel = open_secure_channel(
            client_socket,
            identity,
        )

        message = "Hello - مرحبا"

        send_request(
            channel,
            {
                "type": "message",
                "message": message,
            },
        )

        response = receive_response(channel)

        assert response["message"] == (
            f"Server received: {message}"
        )


def test_unknown_request(identity):
    with tcp_connection(identity) as (client_socket, _):
        channel = open_secure_channel(
            client_socket,
            identity,
        )

        send_request(
            channel,
            {"type": "unknown"},
        )

        response = receive_response(channel)

        assert response["type"] == "error"


def test_invalid_message_type(identity):
    with tcp_connection(identity) as (client_socket, _):
        channel = open_secure_channel(
            client_socket,
            identity,
        )

        send_request(
            channel,
            {
                "type": "message",
                "message": 12345,
            },
        )

        response = receive_response(channel)

        assert response["type"] == "error"


def test_missing_message_field(identity):
    with tcp_connection(identity) as (client_socket, _):
        channel = open_secure_channel(
            client_socket,
            identity,
        )

        send_request(
            channel,
            {"type": "message"},
        )

        response = receive_response(channel)

        assert response["type"] == "error"


def test_oversized_message(identity):
    with tcp_connection(identity) as (client_socket, _):
        channel = open_secure_channel(
            client_socket,
            identity,
        )

        send_request(
            channel,
            {
                "type": "message",
                "message": "x" * (MAX_MESSAGE_BYTES + 1),
            },
        )

        response = receive_response(channel)

        assert response == {
            "type": "error",
            "message": "Message is too large",
        }

        # An application-level error must not corrupt the channel.
        send_request(
            channel,
            {
                "type": "message",
                "message": "Valid message",
            },
        )

        assert receive_response(channel)["type"] == "response"


def test_graceful_disconnect(identity):
    with tcp_connection(identity) as (client_socket, future):
        channel = open_secure_channel(
            client_socket,
            identity,
        )

        send_request(
            channel,
            {"type": "disconnect"},
        )

        response = receive_response(channel)

        assert response["type"] == "goodbye"

        future.result(timeout=5)

        assert_connection_closed(client_socket)


def test_wrong_fingerprint_rejected(identity):
    with tcp_connection(identity) as (client_socket, future):
        with pytest.raises(HandshakeError):
            client_handshake(
                client_socket,
                "00" * 32,
            )

        future.result(timeout=5)


def test_plaintext_client_rejected(identity):
    with tcp_connection(identity) as (client_socket, future):
        hello = receive_packet(client_socket)

        assert hello["type"] == "server_hello"

        send_packet(
            client_socket,
            {
                "type": "message",
                "message": "Plaintext request",
            },
        )

        future.result(timeout=5)

        assert_connection_closed(client_socket)


def test_plaintext_packet_after_handshake(identity):
    with tcp_connection(identity) as (client_socket, future):
        open_secure_channel(
            client_socket,
            identity,
        )

        send_packet(
            client_socket,
            {
                "type": "message",
                "message": "Unencrypted request",
            },
        )

        future.result(timeout=5)

        assert_connection_closed(client_socket)


def test_tampered_hmac_rejected(identity):
    with tcp_connection(identity) as (client_socket, future):
        channel = open_secure_channel(
            client_socket,
            identity,
        )

        message = json.dumps(
            {
                "type": "message",
                "message": "Tamper test",
            }
        )

        packet = channel.encrypt_message(message)

        modified_hmac = bytearray(
            decode_bytes(packet["hmac"])
        )

        modified_hmac[0] ^= 1

        packet["hmac"] = encode_bytes(
            bytes(modified_hmac)
        )

        send_packet(client_socket, packet)

        future.result(timeout=5)

        assert_connection_closed(client_socket)


def test_tampered_ciphertext_rejected(identity):
    with tcp_connection(identity) as (client_socket, future):
        channel = open_secure_channel(
            client_socket,
            identity,
        )

        message = json.dumps(
            {
                "type": "message",
                "message": "Ciphertext tamper test",
            }
        )

        packet = channel.encrypt_message(message)

        ciphertext = bytearray(
            decode_bytes(packet["ciphertext"])
        )

        ciphertext[0] ^= 1

        packet["ciphertext"] = encode_bytes(
            bytes(ciphertext)
        )

        send_packet(client_socket, packet)

        future.result(timeout=5)

        assert_connection_closed(client_socket)


def test_replayed_packet_rejected(identity):
    with tcp_connection(identity) as (client_socket, future):
        channel = open_secure_channel(
            client_socket,
            identity,
        )

        message = json.dumps(
            {
                "type": "message",
                "message": "Replay test",
            }
        )

        packet = channel.encrypt_message(message)

        # The original packet must be accepted.
        send_packet(client_socket, packet)

        response = receive_response(channel)

        assert response["type"] == "response"

        # Sending the exact same packet again must fail.
        send_packet(client_socket, packet)

        future.result(timeout=5)

        assert_connection_closed(client_socket)


def test_malformed_application_json(identity):
    with tcp_connection(identity) as (client_socket, future):
        channel = open_secure_channel(
            client_socket,
            identity,
        )

        channel.send("This is not valid JSON")

        future.result(timeout=5)

        assert_connection_closed(client_socket)


def test_response_is_encrypted_on_wire(identity):
    with tcp_connection(identity) as (client_socket, _):
        channel = open_secure_channel(
            client_socket,
            identity,
        )

        secret_message = "Unique-Private-Message-12345"

        send_request(
            channel,
            {
                "type": "message",
                "message": secret_message,
            },
        )

        # Read the protected packet directly from the network.
        wire_packet = receive_packet(client_socket)

        assert wire_packet["type"] == "secure_message"

        assert "ciphertext" in wire_packet
        assert "nonce" in wire_packet
        assert "tag" in wire_packet
        assert "hmac" in wire_packet

        assert secret_message not in json.dumps(wire_packet)

        decrypted = channel.decrypt_message(wire_packet)

        response = json.loads(decrypted)

        assert response["message"] == (
            f"Server received: {secret_message}"
        )


def test_concurrent_independent_connections(identity):
    """Verify concurrent server handlers and independent sessions."""

    def run_client(index):
        with tcp_connection(identity) as (client_socket, _):
            channel = open_secure_channel(
                client_socket,
                identity,
            )

            message = f"Client {index}"

            send_request(
                channel,
                {
                    "type": "message",
                    "message": message,
                },
            )

            response = receive_response(channel)

            assert response["message"] == (
                f"Server received: {message}"
            )

            return channel.session_id

    with ThreadPoolExecutor(max_workers=4) as executor:
        session_ids = list(
            executor.map(run_client, range(4))
        )

    assert len(set(session_ids)) == 4

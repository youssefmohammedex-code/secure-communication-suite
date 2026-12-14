
"""Functional and adversarial tests for the RSA handshake."""

import socket
from concurrent.futures import ThreadPoolExecutor

import pytest

from modules import key_management, rsa_module
from network import handshake
from network.handshake import (
    HandshakeError,
    client_handshake,
    server_handshake,
)
from network.protocol import receive_packet, send_packet
from network.security_utils import decode_bytes, encode_bytes


@pytest.fixture(scope="module")
def identity():
    """Generate a temporary RSA server identity."""

    private_key, public_key = rsa_module.generate_key_pair()

    fingerprint = key_management.get_fingerprint(
        public_key
    )

    return private_key, public_key, fingerprint


@pytest.fixture
def sockets(monkeypatch):
    """Create isolated connected sockets for each test."""

    monkeypatch.setattr(
        handshake,
        "HANDSHAKE_TIMEOUT",
        3.0,
    )

    client, server = socket.socketpair()

    client.settimeout(5)
    server.settimeout(5)

    with client, server:
        yield client, server


def establish_channels(sockets, identity):
    """Execute both sides of a successful handshake."""

    client_socket, server_socket = sockets
    private_key, public_key, fingerprint = identity

    with ThreadPoolExecutor(max_workers=1) as executor:
        future = executor.submit(
            server_handshake,
            server_socket,
            private_key,
            public_key,
        )

        client_channel = client_handshake(
            client_socket,
            fingerprint,
        )

        server_channel = future.result(timeout=5)

    return client_channel, server_channel


def make_hello(public_key, challenge=None, version=1):
    """Construct a server hello for negative tests."""

    if challenge is None:
        challenge = b"x" * 32

    return {
        "type": "server_hello",
        "version": version,
        "public_key": encode_bytes(public_key),
        "challenge": encode_bytes(challenge),
    }


def test_successful_handshake(sockets, identity):
    client, server = establish_channels(
        sockets,
        identity,
    )

    assert client.session_id == server.session_id
    assert len(client.session_id) == 64


def test_directional_keys(sockets, identity):
    client, server = establish_channels(
        sockets,
        identity,
    )

    assert client.send_aes_key == server.receive_aes_key
    assert client.send_hmac_key == server.receive_hmac_key

    assert client.receive_aes_key == server.send_aes_key
    assert client.receive_hmac_key == server.send_hmac_key


def test_independent_session_keys(sockets, identity):
    client, _ = establish_channels(
        sockets,
        identity,
    )

    keys = {
        client.send_aes_key,
        client.send_hmac_key,
        client.receive_aes_key,
        client.receive_hmac_key,
    }

    assert len(keys) == 4
    assert all(len(key) == 32 for key in keys)


def test_client_to_server_message(sockets, identity):
    client, server = establish_channels(
        sockets,
        identity,
    )

    client.send("Hello secure server")

    assert server.receive() == "Hello secure server"


def test_server_to_client_message(sockets, identity):
    client, server = establish_channels(
        sockets,
        identity,
    )

    server.send("Hello secure client")

    assert client.receive() == "Hello secure client"


def test_multiple_messages(sockets, identity):
    client, server = establish_channels(
        sockets,
        identity,
    )

    for index in range(10):
        message = f"Message {index}"

        client.send(message)

        assert server.receive() == message

        reply = f"Reply {index}"

        server.send(reply)

        assert client.receive() == reply


def test_unicode_message(sockets, identity):
    client, server = establish_channels(
        sockets,
        identity,
    )

    message = "Secure message - مرحبا"

    client.send(message)

    assert server.receive() == message


def test_fresh_sessions(identity):
    sessions = []

    for _ in range(2):
        client_socket, server_socket = socket.socketpair()

        with client_socket, server_socket:
            client_socket.settimeout(5)
            server_socket.settimeout(5)

            client, _ = establish_channels(
                (client_socket, server_socket),
                identity,
            )

            sessions.append((
                client.session_id,
                client.send_aes_key,
                client.send_hmac_key,
                client.receive_aes_key,
                client.receive_hmac_key,
            ))

    assert all(
        first != second
        for first, second in zip(
            sessions[0],
            sessions[1],
            strict=True,
        )
    )


def test_wrong_fingerprint(sockets, identity):
    client, server = sockets
    private_key, public_key, _ = identity

    with ThreadPoolExecutor(max_workers=1) as executor:
        future = executor.submit(
            server_handshake,
            server,
            private_key,
            public_key,
        )

        with pytest.raises(HandshakeError):
            client_handshake(client, "00" * 32)

        with pytest.raises(HandshakeError):
            future.result(timeout=5)


def test_missing_fingerprint(sockets):
    client, _ = sockets

    with pytest.raises(
        HandshakeError,
        match="Trusted server fingerprint required",
    ):
        client_handshake(client, "")


def test_unsupported_version(sockets, identity):
    client, server = sockets
    _, public_key, fingerprint = identity

    send_packet(
        server,
        make_hello(public_key, version=999),
    )

    with pytest.raises(
        HandshakeError,
        match="Unsupported protocol version",
    ):
        client_handshake(client, fingerprint)


def test_boolean_version_rejected(sockets, identity):
    client, server = sockets
    _, public_key, fingerprint = identity

    send_packet(
        server,
        make_hello(public_key, version=True),
    )

    with pytest.raises(HandshakeError):
        client_handshake(client, fingerprint)


def test_invalid_challenge_length(sockets, identity):
    client, server = sockets
    _, public_key, fingerprint = identity

    send_packet(
        server,
        make_hello(public_key, challenge=b"short"),
    )

    with pytest.raises(HandshakeError):
        client_handshake(client, fingerprint)


def test_missing_hello_field(sockets, identity):
    client, server = sockets
    _, public_key, fingerprint = identity

    packet = make_hello(public_key)

    del packet["challenge"]

    send_packet(server, packet)

    with pytest.raises(HandshakeError):
        client_handshake(client, fingerprint)


def test_unexpected_packet_type(sockets, identity):
    client, server = sockets
    _, _, fingerprint = identity

    send_packet(server, {
        "type": "plaintext_message",
        "version": 1,
        "message": "Hello",
    })

    with pytest.raises(HandshakeError):
        client_handshake(client, fingerprint)


def test_invalid_rsa_ciphertext_length(sockets, identity):
    client, server = sockets
    private_key, public_key, _ = identity

    with ThreadPoolExecutor(max_workers=1) as executor:
        future = executor.submit(
            server_handshake,
            server,
            private_key,
            public_key,
        )

        receive_packet(client)

        send_packet(client, {
            "type": "client_key_exchange",
            "version": 1,
            "encrypted_keys": encode_bytes(b"invalid"),
        })

        with pytest.raises(HandshakeError):
            future.result(timeout=5)


def test_invalid_rsa_ciphertext_content(sockets, identity):
    client, server = sockets
    private_key, public_key, _ = identity

    with ThreadPoolExecutor(max_workers=1) as executor:
        future = executor.submit(
            server_handshake,
            server,
            private_key,
            public_key,
        )

        receive_packet(client)

        send_packet(client, {
            "type": "client_key_exchange",
            "version": 1,
            "encrypted_keys": encode_bytes(b"\x00" * 256),
        })

        with pytest.raises(HandshakeError):
            future.result(timeout=5)


def test_replayed_key_exchange(sockets, identity):
    client, server = sockets
    private_key, public_key, _ = identity

    # Simulate a key exchange captured from an older session.
    old_challenge = b"\x00" * 32

    keys = b"".join(
        key_management.generate_session_key()
        for _ in range(4)
    )

    old_ciphertext = rsa_module.encrypt(
        old_challenge + keys,
        public_key,
    )

    with ThreadPoolExecutor(max_workers=1) as executor:
        future = executor.submit(
            server_handshake,
            server,
            private_key,
            public_key,
        )

        hello = receive_packet(client)

        assert decode_bytes(
            hello["challenge"]
        ) != old_challenge

        send_packet(client, {
            "type": "client_key_exchange",
            "version": 1,
            "encrypted_keys": encode_bytes(old_ciphertext),
        })

        with pytest.raises(
            HandshakeError,
            match="Handshake challenge mismatch",
        ):
            future.result(timeout=5)


def test_duplicate_keys_rejected_by_server(
    sockets,
    identity,
):
    client, server = sockets
    private_key, public_key, _ = identity

    with ThreadPoolExecutor(max_workers=1) as executor:
        future = executor.submit(
            server_handshake,
            server,
            private_key,
            public_key,
        )

        hello = receive_packet(client)

        challenge = decode_bytes(
            hello["challenge"]
        )

        repeated_key = b"k" * 32

        payload = challenge + repeated_key * 4

        encrypted = rsa_module.encrypt(
            payload,
            public_key,
        )

        send_packet(client, {
            "type": "client_key_exchange",
            "version": 1,
            "encrypted_keys": encode_bytes(encrypted),
        })

        with pytest.raises(
            HandshakeError,
            match="Session keys must be distinct",
        ):
            future.result(timeout=5)


def test_duplicate_keys_rejected_by_client(
    sockets,
    identity,
    monkeypatch,
):
    client, server = sockets
    _, public_key, fingerprint = identity

    monkeypatch.setattr(
        key_management,
        "generate_session_keys",
        lambda: (b"k" * 32, b"k" * 32),
    )

    send_packet(server, make_hello(public_key))

    with pytest.raises(
        HandshakeError,
        match="Session keys must be distinct",
    ):
        client_handshake(client, fingerprint)


def test_modified_server_confirmation(
    sockets,
    identity,
    monkeypatch,
):
    client, server = sockets
    private_key, public_key, fingerprint = identity

    original_send = handshake.send_packet

    def modified_send(sock, packet):
        if packet.get("type") == "server_finished":
            packet = dict(packet)

            proof = bytearray(
                decode_bytes(packet["hmac"])
            )

            proof[0] ^= 1

            packet["hmac"] = encode_bytes(bytes(proof))

        original_send(sock, packet)

    monkeypatch.setattr(
        handshake,
        "send_packet",
        modified_send,
    )

    with ThreadPoolExecutor(max_workers=1) as executor:
        future = executor.submit(
            server_handshake,
            server,
            private_key,
            public_key,
        )

        with pytest.raises(
            HandshakeError,
            match="Handshake confirmation failed",
        ):
            client_handshake(client, fingerprint)

        with pytest.raises(HandshakeError):
            future.result(timeout=5)


def test_modified_client_confirmation(
    sockets,
    identity,
    monkeypatch,
):
    client, server = sockets
    private_key, public_key, fingerprint = identity

    original_send = handshake.send_packet

    def modified_send(sock, packet):
        if packet.get("type") == "client_finished":
            packet = dict(packet)

            proof = bytearray(
                decode_bytes(packet["hmac"])
            )

            proof[0] ^= 1

            packet["hmac"] = encode_bytes(bytes(proof))

        original_send(sock, packet)

    monkeypatch.setattr(
        handshake,
        "send_packet",
        modified_send,
    )

    with ThreadPoolExecutor(max_workers=1) as executor:
        future = executor.submit(
            server_handshake,
            server,
            private_key,
            public_key,
        )

        channel = client_handshake(
            client,
            fingerprint,
        )

        with pytest.raises(
            HandshakeError,
            match="Handshake confirmation failed",
        ):
            future.result(timeout=5)

        # The client must not receive application data
        # from a server that rejected the handshake.
        with pytest.raises((OSError, ValueError)):
            channel.receive()


def test_mismatched_server_identity(sockets, identity):
    _, server = sockets
    private_key, _, _ = identity

    _, unrelated_public_key = (
        rsa_module.generate_key_pair()
    )

    with pytest.raises(
        HandshakeError,
        match="Server RSA keys do not match",
    ):
        server_handshake(
            server,
            private_key,
            unrelated_public_key,
        )


def test_private_key_in_server_hello(sockets, identity):
    client, server = sockets
    private_key, _, fingerprint = identity

    send_packet(
        server,
        make_hello(private_key),
    )

    with pytest.raises(
        HandshakeError,
        match="Unexpected RSA private key",
    ):
        client_handshake(client, fingerprint)


def test_interrupted_connection(sockets, identity):
    client, server = sockets
    _, _, fingerprint = identity

    server.close()

    with pytest.raises(HandshakeError):
        client_handshake(client, fingerprint)


def test_handshake_timeout(
    sockets,
    identity,
    monkeypatch,
):
    client, _ = sockets
    _, _, fingerprint = identity

    monkeypatch.setattr(
        handshake,
        "HANDSHAKE_TIMEOUT",
        0.1,
    )

    with pytest.raises(HandshakeError):
        client_handshake(client, fingerprint)

    assert client.fileno() == -1


def test_socket_timeout_restored(sockets, identity):
    client_socket, server_socket = sockets

    client_socket.settimeout(7)
    server_socket.settimeout(9)

    establish_channels(sockets, identity)

    assert client_socket.gettimeout() == 7
    assert server_socket.gettimeout() == 9

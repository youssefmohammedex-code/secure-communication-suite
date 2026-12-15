
"""Integration and security tests for SecureClient."""

import json
import socket
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager

import pytest

from modules import key_management, rsa_module
from network import handshake
from network.client import (
    MAX_MESSAGE_BYTES,
    ClientError,
    SecureClient,
)
from network.handshake import server_handshake
from network.server import handle_client


@pytest.fixture(scope="module")
def identity():
    """Generate an isolated server identity."""

    private_key, public_key = rsa_module.generate_key_pair()

    fingerprint = key_management.get_fingerprint(
        public_key
    )

    return private_key, public_key, fingerprint


@pytest.fixture(autouse=True)
def configure_test_environment(monkeypatch):
    """Isolate fingerprint configuration and timeouts."""

    monkeypatch.delenv(
        "SCS_SERVER_FINGERPRINT",
        raising=False,
    )

    monkeypatch.setattr(
        handshake,
        "HANDSHAKE_TIMEOUT",
        3.0,
    )


@contextmanager
def running_server(identity, handler=handle_client):
    """Run one server connection over real TCP."""

    private_key, public_key, fingerprint = identity

    with socket.socket(
        socket.AF_INET,
        socket.SOCK_STREAM,
    ) as listener:

        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        listener.settimeout(5)

        host, port = listener.getsockname()

        def worker():
            connection, address = listener.accept()

            with connection:
                connection.settimeout(5)

                handler(
                    connection,
                    address,
                    private_key,
                    public_key,
                )

        with ThreadPoolExecutor(max_workers=1) as executor:
            future = executor.submit(worker)

            client = SecureClient(fingerprint)

            try:
                yield client, host, port

            finally:
                client.disconnect()

                future.result(timeout=6)


def assert_disconnected(client):
    """Verify that all connection state was cleared."""

    assert client.connected is False
    assert client.sock is None
    assert client.channel is None
    assert client.session_id is None
    assert client._awaiting_response is False


def test_initial_state():
    client = SecureClient()

    assert_disconnected(client)


def test_successful_connection(identity):
    with running_server(identity) as (client, host, port):
        assert client.connect(host, port) is True

        assert client.connected is True
        assert client.sock is not None
        assert client.channel is not None
        assert len(client.session_id) == 64


def test_encrypted_message(identity):
    with running_server(identity) as (client, host, port):
        client.connect(host, port)

        client.send_message("Hello secure server")

        assert client.receive_message() == (
            "Server received: Hello secure server"
        )


def test_multiple_messages(identity):
    with running_server(identity) as (client, host, port):
        client.connect(host, port)

        for index in range(10):
            message = f"Message {index}"

            client.send_message(message)

            assert client.receive_message() == (
                f"Server received: {message}"
            )


def test_unicode_message(identity):
    with running_server(identity) as (client, host, port):
        client.connect(host, port)

        message = "Hello - مرحبا"

        client.send_message(message)

        assert client.receive_message() == (
            f"Server received: {message}"
        )


def test_empty_message(identity):
    with running_server(identity) as (client, host, port):
        client.connect(host, port)

        client.send_message("")

        assert client.receive_message() == (
            "Server received: "
        )


def test_missing_fingerprint():
    client = SecureClient()

    with pytest.raises(
        ClientError,
        match="trusted server fingerprint",
    ):
        client.connect("127.0.0.1", 5000)

    assert_disconnected(client)


def test_wrong_fingerprint(identity):
    with running_server(identity) as (client, host, port):
        with pytest.raises(ClientError):
            client.connect(
                host,
                port,
                trusted_server_fingerprint="00" * 32,
            )

        assert_disconnected(client)


def test_fingerprint_connect_argument(identity):
    with running_server(identity) as (client, host, port):
        client.trusted_server_fingerprint = None

        _, _, fingerprint = identity

        assert client.connect(
            host,
            port,
            trusted_server_fingerprint=fingerprint,
        )

        assert client.connected


def test_fingerprint_environment_variable(
    identity,
    monkeypatch,
):
    with running_server(identity) as (client, host, port):
        client.trusted_server_fingerprint = None

        _, _, fingerprint = identity

        monkeypatch.setenv(
            "SCS_SERVER_FINGERPRINT",
            fingerprint,
        )

        assert client.connect(host, port)

        assert client.connected


def test_connection_refused():
    client = SecureClient("00" * 32)

    with socket.socket(
        socket.AF_INET,
        socket.SOCK_STREAM,
    ) as reserved_socket:

        reserved_socket.bind(("127.0.0.1", 0))

        host, port = reserved_socket.getsockname()

        with pytest.raises(OSError):
            client.connect(host, port)

    assert_disconnected(client)


def test_send_before_connect():
    client = SecureClient()

    with pytest.raises(ConnectionError):
        client.send_message("Not connected")


def test_receive_before_connect():
    client = SecureClient()

    with pytest.raises(ConnectionError):
        client.receive_message()


def test_duplicate_connection(identity):
    with running_server(identity) as (client, host, port):
        client.connect(host, port)

        original_session = client.session_id

        with pytest.raises(
            ClientError,
            match="already connected",
        ):
            client.connect(host, port)

        assert client.connected
        assert client.session_id == original_session


def test_invalid_message_type(identity):
    with running_server(identity) as (client, host, port):
        client.connect(host, port)

        with pytest.raises(TypeError):
            client.send_message(12345)

        assert client.connected

        client.send_message("Valid message")

        assert client.receive_message() == (
            "Server received: Valid message"
        )


def test_oversized_message(identity):
    with running_server(identity) as (client, host, port):
        client.connect(host, port)

        with pytest.raises(
            ValueError,
            match="too large",
        ):
            client.send_message(
                "x" * (MAX_MESSAGE_BYTES + 1)
            )

        assert client.connected

        client.send_message("Valid message")

        assert client.receive_message() == (
            "Server received: Valid message"
        )


def test_receive_without_pending_response(identity):
    with running_server(identity) as (client, host, port):
        client.connect(host, port)

        with pytest.raises(
            ClientError,
            match="No pending",
        ):
            client.receive_message()

        assert client.connected


def test_second_send_before_receive(identity):
    with running_server(identity) as (client, host, port):
        client.connect(host, port)

        client.send_message("First message")

        with pytest.raises(
            ClientError,
            match="previous response",
        ):
            client.send_message("Second message")

        assert client.receive_message() == (
            "Server received: First message"
        )

        client.send_message("Second message")

        assert client.receive_message() == (
            "Server received: Second message"
        )


def test_graceful_disconnect(identity):
    with running_server(identity) as (client, host, port):
        client.connect(host, port)

        assert client.disconnect() is True

        assert_disconnected(client)


def test_disconnect_without_connection():
    client = SecureClient()

    assert client.disconnect() is False

    assert_disconnected(client)


def test_repeated_disconnect(identity):
    with running_server(identity) as (client, host, port):
        client.connect(host, port)

        assert client.disconnect() is True
        assert client.disconnect() is False

        assert_disconnected(client)


def test_disconnect_with_pending_response(identity):
    with running_server(identity) as (client, host, port):
        client.connect(host, port)

        client.send_message("Pending message")

        assert client.disconnect() is True

        assert_disconnected(client)


def test_fresh_sessions(identity):
    with running_server(identity) as (client, host, port):
        client.connect(host, port)

        first_session = client.session_id

        first_keys = (
            client.channel.send_aes_key,
            client.channel.send_hmac_key,
            client.channel.receive_aes_key,
            client.channel.receive_hmac_key,
        )

    with running_server(identity) as (client, host, port):
        client.connect(host, port)

        second_session = client.session_id

        second_keys = (
            client.channel.send_aes_key,
            client.channel.send_hmac_key,
            client.channel.receive_aes_key,
            client.channel.receive_hmac_key,
        )

    assert first_session != second_session

    assert set(first_keys).isdisjoint(second_keys)


def test_authentication_not_implemented():
    client = SecureClient()

    with pytest.raises(NotImplementedError):
        client.authenticate("test_user", "test_password")


def test_invalid_server_welcome(identity):
    def invalid_server(
        connection,
        address,
        private_key,
        public_key,
    ):
        channel = server_handshake(
            connection,
            private_key,
            public_key,
        )

        channel.send(
            json.dumps(
                {
                    "type": "response",
                    "message": "Invalid welcome",
                }
            )
        )

    with running_server(
        identity,
        invalid_server,
    ) as (client, host, port):

        with pytest.raises(
            ClientError,
            match="Expected encrypted server welcome",
        ):
            client.connect(host, port)

        assert_disconnected(client)


def test_malformed_server_response(identity):
    def invalid_server(
        connection,
        address,
        private_key,
        public_key,
    ):
        channel = server_handshake(
            connection,
            private_key,
            public_key,
        )

        channel.send(
            json.dumps(
                {
                    "type": "welcome",
                    "message": "Secure connection established",
                }
            )
        )

        channel.receive()

        channel.send("Invalid JSON")

    with running_server(
        identity,
        invalid_server,
    ) as (client, host, port):

        client.connect(host, port)

        client.send_message("Test")

        with pytest.raises(ValueError):
            client.receive_message()

        assert_disconnected(client)


def test_unexpected_server_response(identity):
    def invalid_server(
        connection,
        address,
        private_key,
        public_key,
    ):
        channel = server_handshake(
            connection,
            private_key,
            public_key,
        )

        channel.send(
            json.dumps(
                {
                    "type": "welcome",
                    "message": "Secure connection established",
                }
            )
        )

        channel.receive()

        channel.send(
            json.dumps(
                {
                    "type": "unknown",
                    "message": "Unexpected response",
                }
            )
        )

    with running_server(
        identity,
        invalid_server,
    ) as (client, host, port):

        client.connect(host, port)

        client.send_message("Test")

        with pytest.raises(ClientError):
            client.receive_message()

        assert_disconnected(client)


def test_server_connection_lost(identity):
    def closing_server(
        connection,
        address,
        private_key,
        public_key,
    ):
        channel = server_handshake(
            connection,
            private_key,
            public_key,
        )

        channel.send(
            json.dumps(
                {
                    "type": "welcome",
                    "message": "Secure connection established",
                }
            )
        )

        channel.receive()

        connection.shutdown(socket.SHUT_RDWR)

    with running_server(
        identity,
        closing_server,
    ) as (client, host, port):

        client.connect(host, port)

        client.send_message("Test connection loss")

        with pytest.raises((OSError, ValueError)):
            client.receive_message()

        assert_disconnected(client)


def test_concurrent_clients(identity):
    def run_client(index):
        with running_server(
            identity
        ) as (client, host, port):

            client.connect(host, port)

            message = f"Concurrent client {index}"

            client.send_message(message)

            assert client.receive_message() == (
                f"Server received: {message}"
            )

            return client.session_id

    with ThreadPoolExecutor(max_workers=4) as executor:
        sessions = list(
            executor.map(run_client, range(4))
        )

    assert len(set(sessions)) == 4

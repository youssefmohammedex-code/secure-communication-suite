
"""Encrypted TCP client for the Secure Communication Suite."""

import json
import os
import socket
from contextlib import suppress

from modules import rsa_module
from network.handshake import HandshakeError, client_handshake
from network.protocol import decode_object
from network.security_utils import decode_bytes, encode_bytes

HOST = "127.0.0.1"
PORT = 5000

CONNECT_TIMEOUT = 15.0
CLIENT_TIMEOUT = 300.0
DISCONNECT_TIMEOUT = 5.0

MAX_MESSAGE_BYTES = 16 * 1024
MAX_APPLICATION_PACKET_BYTES = 64 * 1024


class ClientError(ConnectionError):
    """Raised when the secure client protocol fails."""


class SecureClient:
    """Manage an encrypted connection to a trusted server."""

    def __init__(self, trusted_server_fingerprint=None):
        self.sock = None
        self.channel = None
        self.authenticated = False
        self.connected = False
        self.session_id = None

        self.trusted_server_fingerprint = (
            trusted_server_fingerprint
        )

        self._awaiting_response = False

    def _close(self):
        """Close the socket and clear the current session."""

        sock = self.sock

        self.sock = None
        self.channel = None
        self.authenticated = False
        self.connected = False
        self.session_id = None
        self._awaiting_response = False

        if sock is not None:
            with suppress(OSError):
                sock.shutdown(socket.SHUT_RDWR)

            with suppress(OSError):
                sock.close()

    def _require_connection(self):
        """Ensure a verified secure connection exists."""

        if (
            not self.connected
            or self.sock is None
            or self.channel is None
        ):
            raise ConnectionError(
                "Client is not securely connected"
            )

    def _send_packet(self, packet):
        """Serialize and send an encrypted application packet."""

        serialized = json.dumps(
            packet,
            ensure_ascii=False,
            sort_keys=True,
            separators=(",", ":"),
            allow_nan=False,
        )

        if (
            len(serialized.encode("utf-8"))
            > MAX_APPLICATION_PACKET_BYTES
        ):
            raise ValueError(
                "Application packet is too large"
            )

        self.channel.send(serialized)

    def _receive_packet(self):
        """Receive and validate an encrypted application packet."""

        serialized = self.channel.receive()

        if (
            len(serialized.encode("utf-8"))
            > MAX_APPLICATION_PACKET_BYTES
        ):
            raise ClientError(
                "Server application packet is too large"
            )

        packet = decode_object(serialized)

        if not isinstance(packet, dict):
            raise ClientError(
                "Invalid server application packet"
            )

        if set(packet) != {"type", "message"}:
            raise ClientError(
                "Invalid server packet fields"
            )

        if not isinstance(packet["type"], str):
            raise ClientError(
                "Invalid server packet type"
            )

        if not isinstance(packet["message"], str):
            raise ClientError(
                "Invalid server message"
            )

        return packet

    def connect(
        self,
        host=HOST,
        port=PORT,
        trusted_server_fingerprint=None,
    ):
        """Establish a verified encrypted connection."""

        if self.connected:
            raise ClientError(
                "Client is already connected"
            )

        self._close()

        fingerprint = trusted_server_fingerprint

        if fingerprint is None:
            fingerprint = self.trusted_server_fingerprint

        if fingerprint is None:
            fingerprint = os.environ.get(
                "SCS_SERVER_FINGERPRINT"
            )

        if (
            not isinstance(fingerprint, str)
            or not fingerprint.strip()
        ):
            raise ClientError(
                "A trusted server fingerprint is required"
            )

        try:
            self.sock = socket.create_connection(
                (host, port),
                timeout=CONNECT_TIMEOUT,
            )

            self.channel = client_handshake(
                self.sock,
                fingerprint,
            )

            # Verify the encrypted welcome before marking
            # the connection as successfully established.
            welcome = self._receive_packet()

            if welcome["type"] != "welcome":
                raise ClientError(
                    "Expected encrypted server welcome"
                )

            if (
                welcome["message"]
                != "Secure connection established"
            ):
                raise ClientError(
                    "Invalid encrypted server welcome"
                )

            self.sock.settimeout(CLIENT_TIMEOUT)

            self.session_id = self.channel.session_id
            self.trusted_server_fingerprint = fingerprint
            self.connected = True

            print("[CLIENT] Secure connection established")
            print("[CLIENT] Server identity verified")
            print("[SERVER]", welcome["message"])

            return True

        except HandshakeError as error:
            self._close()

            raise ClientError(
                "Secure handshake rejected"
            ) from error

        except (OSError, ValueError, TypeError, RecursionError):
            self._close()
            raise

    def _account(self, kind, **fields):
        self._require_connection()
        if self._awaiting_response:
            raise ClientError("Receive the previous response first")
        try:
            self._send_packet({"type": kind, **fields})
            reply = self._receive_packet()
            value = reply["message"]
            if reply["type"] == "error":
                if value == "Authentication required":
                    self.authenticated = False
                return False
            if kind == "challenge_request" and reply["type"] == "challenge":
                challenge = decode_bytes(value)
                if len(challenge) == 32:
                    return challenge
            if (kind == "challenge_request" or reply["type"] != kind + "_result"
                    or value not in {"ok", "denied"}):
                raise ClientError("Invalid account response")
            return value == "ok"
        except (OSError, ValueError, TypeError, RecursionError):
            self._close()
            raise

    def register(self, username, password):
        return self._account("register", username=username, password=password)

    def authenticate(self, username, password):
        if self.authenticated:
            raise ClientError("Log out first")
        self.authenticated = self._account("login", username=username, password=password)
        return self.authenticated

    def enroll_public_key(self, public_key):
        if rsa_module._import_key(public_key).has_private():
            raise ValueError("Enrollment requires a public key")
        return self._account("enroll_key", public_key=encode_bytes(public_key))

    def request_challenge(self, username):
        return self._account("challenge_request", username=username)

    def respond_to_challenge(self, signature):
        if self.authenticated:
            raise ClientError("Log out first")
        self.authenticated = self._account("challenge_response", signature=encode_bytes(signature))
        return self.authenticated

    def logout(self):
        if not self._account("logout"):
            self._close()
            return False
        self.authenticated = False
        return True

    def send_message(self, message):
        """Encrypt and send one application message."""

        self._require_connection()

        if self._awaiting_response:
            raise ClientError(
                "Receive the previous response first"
            )

        if not isinstance(message, str):
            raise TypeError(
                "Message must be a string"
            )

        if len(message.encode("utf-8")) > MAX_MESSAGE_BYTES:
            raise ValueError(
                "Message is too large"
            )

        try:
            self._send_packet(
                {
                    "type": "message",
                    "message": message,
                }
            )

            self._awaiting_response = True

        except (OSError, ValueError, TypeError, RecursionError):
            self._close()
            raise

    def receive_message(self):
        """Receive and decrypt the response to a message."""

        self._require_connection()

        if not self._awaiting_response:
            raise ClientError(
                "No pending server response"
            )

        try:
            packet = self._receive_packet()

            if packet["type"] not in {"response", "error"}:
                raise ClientError(
                    "Unexpected server response"
                )

            self._awaiting_response = False

        except (OSError, ValueError, TypeError, RecursionError):
            self._close()
            raise

        if packet["type"] == "error":
            if packet["message"] == "Authentication required":
                self.authenticated = False
            raise ValueError(
                f"Server rejected request: {packet['message']}"
            )

        return packet["message"]

    def disconnect(self):
        """Request secure disconnection and clear session state."""

        graceful = False

        try:
            if (
                self.connected
                and self.channel is not None
                and self.sock is not None
            ):
                self.sock.settimeout(DISCONNECT_TIMEOUT)

                # Consume an outstanding response before
                # requesting a graceful disconnection.
                if self._awaiting_response:
                    packet = self._receive_packet()

                    if packet["type"] not in {
                        "response",
                        "error",
                    }:
                        raise ClientError(
                            "Unexpected pending response"
                        )

                    self._awaiting_response = False

                self._send_packet(
                    {"type": "disconnect"}
                )

                goodbye = self._receive_packet()

                if goodbye["type"] != "goodbye":
                    raise ClientError(
                        "Invalid disconnect response"
                    )

                graceful = True

        except (OSError, ValueError, TypeError, RecursionError):
            graceful = False

        finally:
            self._close()

        if graceful:
            print("[CLIENT] Secure disconnect completed")

        return graceful


"""Authenticated and encrypted communication over a TCP connection."""

from threading import Lock

from modules import aes_module, hashing_module
from network.protocol import receive_packet, send_packet
from network.replay_protection import ReplayProtection
from network.security_utils import (
    decode_bytes,
    encode_bytes,
    get_authenticated_data,
)


class SecureChannelError(ValueError):
    """Raised when a protected message is invalid."""


class SecureChannel:
    """Manage the cryptographic state of one connection."""

    PACKET_FIELDS = frozenset({
        "type",
        "session_id",
        "counter",
        "nonce",
        "ciphertext",
        "tag",
        "hmac",
    })

    MAX_MESSAGE_SIZE = 512 * 1024

    def __init__(
        self,
        sock,
        session_id,
        send_aes_key,
        send_hmac_key,
        receive_aes_key,
        receive_hmac_key,
    ):
        if not isinstance(session_id, str) or not session_id:
            raise ValueError("Invalid session ID")

        if len(session_id) > 128:
            raise ValueError("Session ID is too long")

        keys = [
            send_aes_key,
            send_hmac_key,
            receive_aes_key,
            receive_hmac_key,
        ]

        for key in keys:
            if not isinstance(key, bytes) or len(key) != 32:
                raise ValueError("Each session key must be 32 bytes")

        if len(set(keys)) != 4:
            raise ValueError("Session keys must be distinct")

        self.sock = sock
        self.session_id = session_id

        self.send_aes_key = send_aes_key
        self.send_hmac_key = send_hmac_key
        self.receive_aes_key = receive_aes_key
        self.receive_hmac_key = receive_hmac_key

        self.replay_protection = ReplayProtection()

        self._send_lock = Lock()
        self._receive_lock = Lock()
        self._failed = False

    def encrypt_message(self, message):
        """Encrypt and authenticate an outgoing text message."""

        if not isinstance(message, str):
            raise TypeError("Message must be a string")

        plaintext = message.encode("utf-8")

        if len(plaintext) > self.MAX_MESSAGE_SIZE:
            raise SecureChannelError("Message is too large")

        encrypted = aes_module.encrypt(
            plaintext,
            self.send_aes_key,
        )

        counter = self.replay_protection.next_counter()

        packet = {
            "type": "secure_message",
            "session_id": self.session_id,
            "counter": counter,
            "nonce": encode_bytes(encrypted["nonce"]),
            "ciphertext": encode_bytes(encrypted["ciphertext"]),
            "tag": encode_bytes(encrypted["tag"]),
        }

        authenticated_data = get_authenticated_data(packet)

        packet["hmac"] = encode_bytes(
            hashing_module.generate_hmac(
                authenticated_data,
                self.send_hmac_key,
            )
        )

        return packet

    def decrypt_message(self, packet):
        """Authenticate and decrypt an incoming protected message."""

        if not isinstance(packet, dict):
            raise SecureChannelError("Invalid packet")

        if set(packet) != self.PACKET_FIELDS:
            raise SecureChannelError("Invalid packet fields")

        if packet["type"] != "secure_message":
            raise SecureChannelError("Invalid packet type")

        if packet["session_id"] != self.session_id:
            raise SecureChannelError("Invalid session ID")

        if not self.replay_protection.validate_counter(
            packet["counter"]
        ):
            raise SecureChannelError(
                "Replay or invalid counter detected"
            )

        try:
            received_hmac = decode_bytes(packet["hmac"])

            if len(received_hmac) != 32:
                raise SecureChannelError("Invalid HMAC length")

            authenticated_data = get_authenticated_data(packet)

            valid_hmac = hashing_module.verify_hmac(
                authenticated_data,
                self.receive_hmac_key,
                received_hmac,
            )

            if not valid_hmac:
                raise SecureChannelError("HMAC verification failed")

            encrypted = {
                "nonce": decode_bytes(packet["nonce"]),
                "ciphertext": decode_bytes(packet["ciphertext"]),
                "tag": decode_bytes(packet["tag"]),
            }

            if len(encrypted["nonce"]) != 12:
                raise SecureChannelError("Invalid nonce length")

            if len(encrypted["tag"]) != 16:
                raise SecureChannelError("Invalid AES tag length")

            if len(encrypted["ciphertext"]) > self.MAX_MESSAGE_SIZE:
                raise SecureChannelError("Message is too large")

            plaintext = aes_module.decrypt(
                encrypted,
                self.receive_aes_key,
            )

            message = plaintext.decode("utf-8")

        except SecureChannelError:
            raise

        except (ValueError, TypeError) as error:
            raise SecureChannelError(
                "Protected message verification failed"
            ) from error

        # Advance the counter only after all verification succeeds.
        self.replay_protection.accept_counter(packet["counter"])

        return message

    def _abort(self):
        """Prevent further communication after a channel failure."""

        self._failed = True

        try:
            self.sock.close()
        except OSError:
            pass

    def send(self, message):
        """Send a protected message over the socket."""

        with self._send_lock:
            if self._failed:
                raise SecureChannelError("Secure channel is closed")

            try:
                packet = self.encrypt_message(message)
                send_packet(self.sock, packet)

            except (OSError, ValueError, TypeError):
                self._abort()
                raise

    def receive(self):
        """Receive and verify a protected network message."""

        with self._receive_lock:
            if self._failed:
                raise SecureChannelError("Secure channel is closed")

            try:
                packet = receive_packet(self.sock)
                return self.decrypt_message(packet)

            except (OSError, ValueError, TypeError):
                self._abort()
                raise

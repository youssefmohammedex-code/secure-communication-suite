
"""RSA-OAEP handshake and authenticated session establishment."""

import hashlib
import hmac
import secrets
import socket
from contextlib import suppress

from Crypto.PublicKey import RSA

from modules import hashing_module, key_management, rsa_module
from network.protocol import receive_packet, send_packet
from network.secure_channel import SecureChannel
from network.security_utils import (
    canonical_json,
    decode_bytes,
    encode_bytes,
)

PROTOCOL_VERSION = 1
HANDSHAKE_TIMEOUT = 15.0

CHALLENGE_SIZE = 32
KEY_SIZE = 32
KEY_COUNT = 4
KEY_MATERIAL_SIZE = KEY_SIZE * KEY_COUNT
PAYLOAD_SIZE = CHALLENGE_SIZE + KEY_MATERIAL_SIZE
RSA_CIPHERTEXT_SIZE = 256
HMAC_SIZE = 32

DOMAIN = b"SCS-HANDSHAKE-V1\x00"


class HandshakeError(Exception):
    """Raised when secure session establishment fails."""


def _abort(sock):
    """Terminate an unsuccessful handshake."""

    with suppress(OSError):
        sock.shutdown(socket.SHUT_RDWR)

    with suppress(OSError):
        sock.close()


def _validate_packet(packet, expected_type, expected_fields):
    """Validate the structure and version of a handshake packet."""

    if not isinstance(packet, dict):
        raise HandshakeError("Invalid handshake packet")

    required_fields = {
        "type",
        "version",
        *expected_fields,
    }

    if set(packet) != required_fields:
        raise HandshakeError("Invalid handshake packet fields")

    if packet["type"] != expected_type:
        raise HandshakeError("Unexpected handshake packet type")

    if (
        type(packet["version"]) is not int
        or packet["version"] != PROTOCOL_VERSION
    ):
        raise HandshakeError("Unsupported protocol version")


def _decode_field(value, expected_size):
    """Decode a Base64 field and verify its exact length."""

    decoded = decode_bytes(value)

    if len(decoded) != expected_size:
        raise HandshakeError("Invalid handshake field length")

    return decoded


def _validate_public_key(public_key):
    """Require a public-only RSA-2048 key."""

    if len(public_key) > 4096:
        raise HandshakeError("Oversized RSA public key")
    imported = RSA.import_key(public_key)

    if imported.has_private():
        raise HandshakeError("Unexpected RSA private key")

    if imported.size_in_bits() != 2048:
        raise HandshakeError("RSA-2048 public key required")


def _validate_server_identity(private_key, public_key):
    """Verify that the server possesses a matching RSA key pair."""

    _validate_public_key(public_key)

    private = RSA.import_key(private_key)
    public = RSA.import_key(public_key)

    if not private.has_private():
        raise HandshakeError("Server private key required")

    if private.size_in_bits() != 2048:
        raise HandshakeError("RSA-2048 private key required")

    if private.n != public.n or private.e != public.e:
        raise HandshakeError("Server RSA keys do not match")


def _validate_keys(keys):
    """Require four independent 256-bit session keys."""

    if len(keys) != KEY_COUNT:
        raise HandshakeError("Invalid number of session keys")

    for key in keys:
        if not isinstance(key, bytes) or len(key) != KEY_SIZE:
            raise HandshakeError("Invalid session key")

    if len(set(keys)) != KEY_COUNT:
        raise HandshakeError("Session keys must be distinct")


def _generate_keys():
    """Generate separate AES and HMAC keys for both directions."""

    client_aes, client_hmac = (
        key_management.generate_session_keys()
    )

    server_aes, server_hmac = (
        key_management.generate_session_keys()
    )

    keys = (
        client_aes,
        client_hmac,
        server_aes,
        server_hmac,
    )

    _validate_keys(keys)

    return keys


def _transcript_hash(server_hello, client_key_exchange):
    """Bind the handshake confirmations to both initial packets."""

    transcript = canonical_json({
        "server_hello": server_hello,
        "client_key_exchange": client_key_exchange,
    })

    return hashlib.sha256(
        DOMAIN + transcript
    ).digest()


def _confirmation_data(role, transcript_hash):
    """Separate client and server confirmation messages."""

    return DOMAIN + role + b"\x00" + transcript_hash


def _send_confirmation(sock, role, key, transcript_hash):
    """Send an authenticated handshake confirmation."""

    confirmation = hashing_module.generate_hmac(
        _confirmation_data(role, transcript_hash),
        key,
    )

    send_packet(sock, {
        "type": role.decode("ascii") + "_finished",
        "version": PROTOCOL_VERSION,
        "hmac": encode_bytes(confirmation),
    })


def _receive_confirmation(sock, role, key, transcript_hash):
    """Verify the peer's authenticated handshake confirmation."""

    packet = receive_packet(sock)

    _validate_packet(
        packet,
        role.decode("ascii") + "_finished",
        {"hmac"},
    )

    received_hmac = _decode_field(
        packet["hmac"],
        HMAC_SIZE,
    )

    valid = hashing_module.verify_hmac(
        _confirmation_data(role, transcript_hash),
        key,
        received_hmac,
    )

    if not valid:
        raise HandshakeError(
            "Handshake confirmation failed"
        )


def client_handshake(
    sock,
    trusted_server_fingerprint,
):
    """Authenticate the server and establish a secure channel."""

    try:
        previous_timeout = sock.gettimeout()
        sock.settimeout(HANDSHAKE_TIMEOUT)

        if (
            not isinstance(trusted_server_fingerprint, str)
            or not trusted_server_fingerprint.strip()
        ):
            raise HandshakeError(
                "Trusted server fingerprint required"
            )

        # 1. Receive and validate the server hello.

        server_hello = receive_packet(sock)

        _validate_packet(
            server_hello,
            "server_hello",
            {"public_key", "challenge"},
        )

        public_key = decode_bytes(
            server_hello["public_key"]
        )

        _validate_public_key(public_key)

        challenge = _decode_field(
            server_hello["challenge"],
            CHALLENGE_SIZE,
        )

        # 2. Verify the independently trusted server identity.

        if not key_management.verify_fingerprint(
            public_key,
            trusted_server_fingerprint,
        ):
            raise HandshakeError(
                "Server fingerprint verification failed"
            )

        # 3. Generate four directional session keys.

        keys = _generate_keys()

        (
            client_aes,
            client_hmac,
            server_aes,
            server_hmac,
        ) = keys

        # 4. Bind the session keys to the server challenge.

        payload = challenge + b"".join(keys)

        if len(payload) != PAYLOAD_SIZE:
            raise HandshakeError(
                "Invalid key exchange payload"
            )

        encrypted_payload = rsa_module.encrypt(
            payload,
            public_key,
        )

        if len(encrypted_payload) != RSA_CIPHERTEXT_SIZE:
            raise HandshakeError(
                "Invalid RSA ciphertext length"
            )

        # 5. Send the RSA-encrypted key material.

        client_key_exchange = {
            "type": "client_key_exchange",
            "version": PROTOCOL_VERSION,
            "encrypted_keys": encode_bytes(
                encrypted_payload
            ),
        }

        send_packet(sock, client_key_exchange)

        transcript_hash = _transcript_hash(
            server_hello,
            client_key_exchange,
        )

        # 6. Verify that the server decrypted the correct keys.

        _receive_confirmation(
            sock,
            b"server",
            server_hmac,
            transcript_hash,
        )

        # 7. Confirm the client's possession of the keys.

        _send_confirmation(
            sock,
            b"client",
            client_hmac,
            transcript_hash,
        )

        # 8. Construct the client-side secure channel.

        channel = SecureChannel(
            sock=sock,
            session_id=transcript_hash.hex(),
            send_aes_key=client_aes,
            send_hmac_key=client_hmac,
            receive_aes_key=server_aes,
            receive_hmac_key=server_hmac,
        )

        sock.settimeout(previous_timeout)

        return channel

    except HandshakeError:
        _abort(sock)
        raise

    except (OSError, ValueError, TypeError) as error:
        _abort(sock)

        raise HandshakeError(
            "Client handshake failed"
        ) from error


def server_handshake(
    sock,
    private_key,
    public_key,
):
    """Establish a secure channel using the server's RSA identity."""

    try:
        previous_timeout = sock.gettimeout()
        sock.settimeout(HANDSHAKE_TIMEOUT)

        # 1. Validate the server identity.

        _validate_server_identity(
            private_key,
            public_key,
        )

        # 2. Generate a fresh challenge for this connection.

        challenge = secrets.token_bytes(
            CHALLENGE_SIZE
        )

        server_hello = {
            "type": "server_hello",
            "version": PROTOCOL_VERSION,
            "public_key": encode_bytes(public_key),
            "challenge": encode_bytes(challenge),
        }

        send_packet(sock, server_hello)

        # 3. Receive the encrypted session keys.

        client_key_exchange = receive_packet(sock)

        _validate_packet(
            client_key_exchange,
            "client_key_exchange",
            {"encrypted_keys"},
        )

        encrypted_payload = _decode_field(
            client_key_exchange["encrypted_keys"],
            RSA_CIPHERTEXT_SIZE,
        )

        # 4. Recover the session keys using the RSA private key.

        payload = rsa_module.decrypt(
            encrypted_payload,
            private_key,
        )

        if len(payload) != PAYLOAD_SIZE:
            raise HandshakeError(
                "Invalid key exchange payload"
            )

        received_challenge = payload[:CHALLENGE_SIZE]

        if not hmac.compare_digest(
            received_challenge,
            challenge,
        ):
            raise HandshakeError(
                "Handshake challenge mismatch"
            )

        key_material = payload[CHALLENGE_SIZE:]

        keys = tuple(
            key_material[offset:offset + KEY_SIZE]
            for offset in range(
                0,
                KEY_MATERIAL_SIZE,
                KEY_SIZE,
            )
        )

        _validate_keys(keys)

        (
            client_aes,
            client_hmac,
            server_aes,
            server_hmac,
        ) = keys

        transcript_hash = _transcript_hash(
            server_hello,
            client_key_exchange,
        )

        # 5. Prove possession of the decrypted session keys.

        _send_confirmation(
            sock,
            b"server",
            server_hmac,
            transcript_hash,
        )

        # 6. Verify the client's confirmation.

        _receive_confirmation(
            sock,
            b"client",
            client_hmac,
            transcript_hash,
        )

        # 7. Construct the server-side secure channel.

        channel = SecureChannel(
            sock=sock,
            session_id=transcript_hash.hex(),
            send_aes_key=server_aes,
            send_hmac_key=server_hmac,
            receive_aes_key=client_aes,
            receive_hmac_key=client_hmac,
        )

        sock.settimeout(previous_timeout)

        return channel

    except HandshakeError:
        _abort(sock)
        raise

    except (OSError, ValueError, TypeError) as error:
        _abort(sock)

        raise HandshakeError(
            "Server handshake failed"
        ) from error

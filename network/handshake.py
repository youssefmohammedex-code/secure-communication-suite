
class HandshakeError(Exception):
    """Raised when secure session establishment fails."""
    pass


def client_handshake(sock, trusted_server_fingerprint):
    """
    Establish a secure session from the client side.

    Planned steps:
    1. Receive the server public key and fresh challenge.
    2. Verify the server's trusted public key fingerprint.
    3. Generate independent AES and HMAC session keys.
    4. Encrypt session key material using RSA-OAEP.
    5. Send the encrypted key material to the server.
    6. Verify authenticated handshake confirmation.
    7. Return the established SecureChannel.
    """

    raise NotImplementedError(
        "Waiting for RSA and key management modules"
    )


def server_handshake(sock, private_key, public_key):
    """
    Establish a secure session from the server side.

    Planned steps:
    1. Generate a fresh handshake challenge.
    2. Send the server public key and challenge.
    3. Receive RSA-encrypted session key material.
    4. Decrypt and validate the session key material.
    5. Confirm the handshake using authenticated data.
    6. Return the established SecureChannel.
    """

    raise NotImplementedError(
        "Waiting for RSA and key management modules"
    )

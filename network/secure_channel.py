
from network.replay_protection import ReplayProtection


class SecureChannel:
    """Manage the cryptographic state of one connection."""

    def __init__(
        self,
        sock,
        session_id,
        send_aes_key,
        send_hmac_key,
        receive_aes_key,
        receive_hmac_key
    ):
        self.sock = sock
        self.session_id = session_id

        keys = [
            send_aes_key,
            send_hmac_key,
            receive_aes_key,
            receive_hmac_key
        ]

        for key in keys:
            if not isinstance(key, bytes) or len(key) != 32:
                raise ValueError("Each session key must be 32 bytes")

        if len(set(keys)) != 4:
            raise ValueError("Session keys must be distinct")

        self.send_aes_key = send_aes_key
        self.send_hmac_key = send_hmac_key

        self.receive_aes_key = receive_aes_key
        self.receive_hmac_key = receive_hmac_key

        self.replay_protection = ReplayProtection()

    def encrypt_message(self, message):
        """Encrypt and authenticate an outgoing message."""

        raise NotImplementedError(
            "Waiting for AES and HMAC modules"
        )

    def decrypt_message(self, packet):
        """Verify and decrypt an incoming message."""

        raise NotImplementedError(
            "Waiting for AES and HMAC modules"
        )

    def send(self, message):
        """Send a protected network message."""

        raise NotImplementedError(
            "Secure transmission is not implemented yet"
        )

    def receive(self):
        """Receive a protected network message."""

        raise NotImplementedError(
            "Secure reception is not implemented yet"
        )

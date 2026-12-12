"""RSA-2048 OAEP, PSS signatures, and hybrid AES-256-GCM encryption."""

from Crypto.Cipher import PKCS1_OAEP
from Crypto.Hash import SHA256
from Crypto.PublicKey import RSA
from Crypto.Random import get_random_bytes
from Crypto.Signature import pss

from modules import aes_module

_RSA_BITS = 2048
_AES_KEY_BYTES = 32


def _import_key(pem: bytes, *, require_private: bool = False) -> RSA.RsaKey:
    key = RSA.import_key(pem)
    if key.size_in_bits() != _RSA_BITS:
        raise ValueError("Expected an RSA-2048 key")
    if require_private and not key.has_private():
        raise ValueError("Expected an RSA private key")
    return key


def generate_key_pair() -> tuple[bytes, bytes]:
    """Return (private_key, public_key) as PEM bytes."""
    private_key = RSA.generate(_RSA_BITS)
    return private_key.export_key(pkcs=8), private_key.public_key().export_key()


def encrypt(data: bytes, public_key: bytes) -> bytes:
    """Encrypt up to 190 bytes with RSA-OAEP and SHA-256."""
    key = _import_key(public_key).public_key()
    return PKCS1_OAEP.new(key, hashAlgo=SHA256).encrypt(data)


def decrypt(data: bytes, private_key: bytes) -> bytes:
    """Decrypt an OAEP ciphertext or raise ValueError if it is invalid."""
    key = _import_key(private_key, require_private=True)
    return PKCS1_OAEP.new(key, hashAlgo=SHA256).decrypt(data)


def sign(data: bytes, private_key: bytes) -> bytes:
    """Sign data with RSA-PSS and SHA-256."""
    key = _import_key(private_key, require_private=True)
    return pss.new(key, salt_bytes=SHA256.digest_size).sign(SHA256.new(data))


def verify(data: bytes, signature: bytes, public_key: bytes) -> bool:
    """Return whether the signature matches the data and verification key."""
    try:
        key = _import_key(public_key).public_key()
        pss.new(key, salt_bytes=SHA256.digest_size).verify(
            SHA256.new(data), signature
        )
    except (ValueError, TypeError):
        return False
    return True


def hybrid_encrypt(data: bytes, public_key: bytes) -> dict[str, bytes]:
    """Encrypt data with AES-GCM and wrap its fresh AES key with RSA-OAEP."""
    aes_key = get_random_bytes(_AES_KEY_BYTES)
    wrapped_key = encrypt(aes_key, public_key)
    encrypted_data = aes_module.encrypt(data, aes_key)
    return {"wrapped_key": wrapped_key, **encrypted_data}


def hybrid_decrypt(packet: dict[str, bytes], private_key: bytes) -> bytes:
    """Unwrap the AES key and return plaintext after GCM tag verification."""
    try:
        wrapped_key = packet["wrapped_key"]
        encrypted_data = {
            name: packet[name] for name in ("nonce", "ciphertext", "tag")
        }
    except (KeyError, TypeError) as exc:
        raise ValueError("Invalid hybrid packet") from exc

    if not isinstance(wrapped_key, bytes) or any(
        not isinstance(value, bytes) for value in encrypted_data.values()
    ):
        raise ValueError("Hybrid packet fields must be bytes")

    if len(encrypted_data["nonce"]) != 12 or len(encrypted_data["tag"]) != 16:
        raise ValueError("Invalid GCM nonce or tag length")

    aes_key = decrypt(wrapped_key, private_key)
    if len(aes_key) != _AES_KEY_BYTES:
        raise ValueError("Invalid AES-256 key length")
    return aes_module.decrypt(encrypted_data, aes_key)

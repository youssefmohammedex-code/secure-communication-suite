"""Checks that the CI environment has the crypto library the suite relies on.

Each module owner adds their own test file next to this one, e.g. tests/test_block_cipher.py.
"""

from Crypto.Cipher import AES
from Crypto.Random import get_random_bytes


def test_pycryptodome_aes_round_trip():
    key = get_random_bytes(16)
    cipher = AES.new(key, AES.MODE_EAX)
    ciphertext, tag = cipher.encrypt_and_digest(b"hello team")

    decipher = AES.new(key, AES.MODE_EAX, nonce=cipher.nonce)
    assert decipher.decrypt_and_verify(ciphertext, tag) == b"hello team"

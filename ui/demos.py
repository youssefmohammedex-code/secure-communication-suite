"""Interactive demonstrations of every project module (Member 6).

Each demo takes a ``prompt`` callable (label -> text) so the CLI and the tests
can drive it. Demos generate their own throwaway keys in memory, print only
non-secret values (nonces, ciphertext, tags, digests, fingerprints) and never
print or write a key. Files are created only in a temporary folder that is
removed afterwards.
"""

import os
import tempfile
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor

from Crypto.Random import get_random_bytes

from modules import aes_module, hashing_module, key_management, rsa_module

Prompt = Callable[[str], str]

_PREVIEW = 16


def _hex(data: bytes) -> str:
    """Short hex preview of binary data for display."""
    text = data.hex()
    if len(data) > _PREVIEW:
        return text[: _PREVIEW * 2] + "..."
    return text


def _flip_first_byte(data: bytes) -> bytes:
    return bytes([data[0] ^ 0x01]) + data[1:]


def _result(label: str, accepted: bool, expected: bool) -> None:
    outcome = "accepted" if accepted else "REJECTED"
    note = "ok" if accepted == expected else "UNEXPECTED"
    print(f"  {label}: {outcome} [{note}]")


def _message(prompt: Prompt, default: str) -> bytes:
    text = prompt(f"Message [{default}]: ") or default
    return text.encode("utf-8")


def aes_demo(prompt: Prompt) -> None:
    """AES-256-GCM: encrypt, decrypt, and show that tampering is rejected."""
    print("\n--- AES-256-GCM ---")
    plaintext = _message(prompt, "attack at dawn")
    key = get_random_bytes(32)

    packet = aes_module.encrypt(plaintext, key)
    print(f"  nonce      : {packet['nonce'].hex()} ({len(packet['nonce'])} bytes)")
    print(f"  ciphertext : {_hex(packet['ciphertext'])}")
    print(f"  tag        : {packet['tag'].hex()} ({len(packet['tag'])} bytes)")

    recovered = aes_module.decrypt(packet, key)
    _result("Decrypt with the right key", recovered == plaintext, True)

    if packet["ciphertext"]:
        tampered = dict(packet)
        tampered["ciphertext"] = _flip_first_byte(packet["ciphertext"])
        try:
            aes_module.decrypt(tampered, key)
            accepted = True
        except ValueError:
            accepted = False
        _result("Decrypt after changing one ciphertext byte", accepted, False)

    try:
        aes_module.decrypt(packet, get_random_bytes(32))
        accepted = True
    except ValueError:
        accepted = False
    _result("Decrypt with a wrong key", accepted, False)

    # Independent records, each encrypted with its own fresh GCM nonce.
    with ThreadPoolExecutor(max_workers=2) as pool:
        records = [plaintext + bytes([i]) for i in range(4)]
        encrypted = list(pool.map(lambda data: aes_module.encrypt(data, key), records))
        restored = list(pool.map(lambda item: aes_module.decrypt(item, key), encrypted))
    _result("Parallel AES round trip", restored == records, True)

    second = aes_module.encrypt(plaintext, key)
    _result(
        "Same message, fresh nonce each time",
        second["nonce"] != packet["nonce"],
        True,
    )


def aes_file_demo(prompt: Prompt) -> None:
    """Encrypt and decrypt a file (data at rest) and compare SHA-256 digests."""
    print("\n--- AES file encryption (data at rest) ---")
    text = prompt("Text to write into the file [secret notes]: ") or "secret notes"
    key = get_random_bytes(32)

    with tempfile.TemporaryDirectory() as folder:
        plain = os.path.join(folder, "plain.txt")
        encrypted = os.path.join(folder, "plain.txt.enc")
        restored = os.path.join(folder, "restored.txt")

        with open(plain, "w", encoding="utf-8") as handle:
            handle.write(text)

        aes_module.encrypt_file(plain, encrypted, key)
        aes_module.decrypt_file(encrypted, restored, key)

        print(f"  original SHA-256 : {hashing_module.hash_file(plain)}")
        print(f"  encrypted SHA-256: {hashing_module.hash_file(encrypted)}")
        print(f"  restored SHA-256 : {hashing_module.hash_file(restored)}")
        _result(
            "Restored file matches the original",
            hashing_module.hash_file(plain) == hashing_module.hash_file(restored),
            True,
        )

        with open(encrypted, "rb") as handle:
            blob = bytearray(handle.read())
        blob[-1] ^= 0x01
        with open(encrypted, "wb") as handle:
            handle.write(bytes(blob))
        try:
            aes_module.decrypt_file(encrypted, restored + ".bad", key)
            accepted = True
        except ValueError:
            accepted = False
        _result("Decrypt after changing one byte of the file", accepted, False)


def rsa_demo(prompt: Prompt) -> None:
    """RSA-2048: OAEP encryption, PSS signatures and hybrid encryption."""
    print("\n--- RSA-2048 (OAEP and PSS, SHA-256) ---")
    print("  Generating a 2048-bit key pair...")
    private_key, public_key = rsa_module.generate_key_pair()
    print(f"  SHA-256 of the public key: {hashing_module.sha256(public_key)[:32]}...")

    data = _message(prompt, "hello rsa")

    ciphertext = rsa_module.encrypt(data[:190], public_key)
    print(f"  OAEP ciphertext: {_hex(ciphertext)} ({len(ciphertext)} bytes)")
    _result(
        "OAEP decrypt with the private key",
        rsa_module.decrypt(ciphertext, private_key) == data[:190],
        True,
    )

    signature = rsa_module.sign(data, private_key)
    print(f"  PSS signature  : {_hex(signature)} ({len(signature)} bytes)")
    _result("Verify the signature", rsa_module.verify(data, signature, public_key), True)
    _result(
        "Verify after changing the message",
        rsa_module.verify(data + b"!", signature, public_key),
        False,
    )
    _, other_public = rsa_module.generate_key_pair()
    _result(
        "Verify with a different public key",
        rsa_module.verify(data, signature, other_public),
        False,
    )

    packet = rsa_module.hybrid_encrypt(data, public_key)
    _result(
        "Hybrid (RSA wraps AES key) round trip",
        rsa_module.hybrid_decrypt(packet, private_key) == data,
        True,
    )


def hashing_demo(prompt: Prompt) -> None:
    """SHA-256, HMAC-SHA256 and tamper detection."""
    print("\n--- SHA-256 and HMAC-SHA256 ---")
    data = _message(prompt, "transfer 100 to alice")
    changed = data[:-1] + bytes([data[-1] ^ 0x01])

    print(f"  SHA-256(message)         : {hashing_module.sha256(data)}")
    print(f"  SHA-256(one bit changed) : {hashing_module.sha256(changed)}")

    key = get_random_bytes(32)
    tag = hashing_module.generate_hmac(data, key)
    print(f"  HMAC-SHA256              : {tag.hex()}")
    _result("Verify the HMAC", hashing_module.verify_hmac(data, key, tag), True)
    _result(
        "Verify the HMAC after changing the message",
        hashing_module.verify_hmac(changed, key, tag),
        False,
    )
    _result(
        "Verify the HMAC with a wrong key",
        hashing_module.verify_hmac(data, get_random_bytes(32), tag),
        False,
    )


def tamper_demo(prompt: Prompt) -> None:
    """Run Member 4's full tamper-detection demo script."""
    from scripts import tamper_demo as script

    print()
    script.main()


def key_management_demo(prompt: Prompt) -> None:
    """Show key generation and fingerprints, if Member 5's module is delivered."""
    print("\n--- Key management ---")
    needed = ("generate_session_keys", "get_fingerprint", "verify_fingerprint")
    missing = [name for name in needed if not hasattr(key_management, name)]
    if missing:
        print("  The key management module is not available yet")
        print(f"  (missing: {', '.join(missing)}).")
        return

    aes_key, hmac_key = key_management.generate_session_keys()
    _result("AES and HMAC keys are 32 bytes", len(aes_key) == len(hmac_key) == 32, True)
    _result("AES and HMAC keys are different", aes_key != hmac_key, True)

    with key_management.temporary_keystore():
        password = get_random_bytes(32).hex()
        key_management.save_key("demo", aes_key, password)
        _result("Encrypted store and load", key_management.load_key("demo", password) == aes_key, True)
        rotated = key_management.rotate_key("demo", password)
        _result("Rotation changes key", rotated != aes_key, True)
        _result("Rotated key expired", key_management.is_key_expired("demo"), False)

    _, public_key = rsa_module.generate_key_pair()
    fingerprint = key_management.get_fingerprint(public_key)
    print(f"  public key fingerprint: {fingerprint}")
    _result(
        "Fingerprint matches its own key",
        key_management.verify_fingerprint(public_key, fingerprint),
        True,
    )
    _, other_public = rsa_module.generate_key_pair()
    _result(
        "Fingerprint matches a different key",
        key_management.verify_fingerprint(other_public, fingerprint),
        False,
    )


DEMOS: list[tuple[str, Callable[[Prompt], None]]] = [
    ("AES-256-GCM text encryption", aes_demo),
    ("AES file encryption (data at rest)", aes_file_demo),
    ("RSA-2048 encryption, signatures, hybrid", rsa_demo),
    ("SHA-256 and HMAC-SHA256", hashing_demo),
    ("Tamper-detection demo (hashing and replay)", tamper_demo),
    ("Key management", key_management_demo),
]


def run_demo_menu(prompt: Prompt) -> None:
    """Let the user pick demos until they go back."""
    while True:
        print("\nCryptography demos")
        for number, (title, _) in enumerate(DEMOS, start=1):
            print(f"{number}) {title}")
        print(f"{len(DEMOS) + 1}) Back")

        choice = prompt("Select a demo: ")
        if choice in ("", str(len(DEMOS) + 1)):
            return
        if choice not in {str(i) for i in range(1, len(DEMOS) + 1)}:
            print("Unknown option.")
            continue

        _, demo = DEMOS[int(choice) - 1]
        try:
            demo(prompt)
        except (ValueError, TypeError, OSError) as error:
            print(f"[ERROR] {error}")

"""Tamper-detection demo for the hashing module (Member 4).

Run from the repository root:

    python -m scripts.tamper_demo

It shows three things:

1. SHA-256 avalanche: changing one character changes the whole digest.
2. File integrity: editing one byte of a file changes its SHA-256 hash.
3. Packet authentication: a receiver checks the HMAC-SHA256 of every
   secure packet (docs/network_protocol.md) and rejects any packet whose
   fields were changed, then rejects a replayed packet by its counter.

The AES module is not merged yet, so the packet's nonce, ciphertext and
tag are random placeholder bytes. HMAC covers them exactly as it will
cover real AES-GCM output.

No keys are printed. The script exits with status 1 if any outcome is
not the expected one, so it doubles as a smoke test.
"""

import copy
import os
import sys
import tempfile

from modules.hashing_module import (
    HMAC_SIZE,
    generate_hmac,
    hash_file,
    sha256,
    verify_hmac,
)
from network.replay_protection import ReplayProtection
from network.security_utils import (
    decode_bytes,
    encode_bytes,
    get_authenticated_data,
)

_failures = []


def _report(label, accepted, expected):
    """Print one outcome and remember it if it was not the expected one."""
    outcome = "ACCEPTED" if accepted else "REJECTED"
    ok = accepted == expected
    mark = "ok  " if ok else "FAIL"
    print(f"  [{mark}] {label:<44} {outcome}")
    if not ok:
        _failures.append(label)


def _short(hex_digest):
    return f"{hex_digest[:16]}...{hex_digest[-8:]}"


# --- 1. SHA-256 avalanche -------------------------------------------------

def demo_avalanche():
    print("1. SHA-256 avalanche effect")
    a, b = b"Transfer 100 EGP to Alice", b"Transfer 900 EGP to Alice"
    digest_a, digest_b = sha256(a), sha256(b)
    bits_a = int(digest_a, 16)
    bits_b = int(digest_b, 16)
    changed = (bits_a ^ bits_b).bit_count()
    print(f"  {a.decode()!r:<30} -> {_short(digest_a)}")
    print(f"  {b.decode()!r:<30} -> {_short(digest_b)}")
    print(f"  One character changed; {changed} of 256 digest bits flipped.")
    _report("digest of changed message matches original",
            digest_a == digest_b, False)
    print()


# --- 2. File integrity ----------------------------------------------------

def demo_file_integrity():
    print("2. File integrity with SHA-256")
    with tempfile.TemporaryDirectory() as folder:
        path = os.path.join(folder, "report.txt")
        with open(path, "wb") as handle:
            handle.write(b"Quarterly results: revenue up 4%.\n" * 1000)
        original = hash_file(path)
        print(f"  original file hash   {_short(original)}")

        _report("unchanged file matches its hash",
                hash_file(path) == original, True)

        with open(path, "r+b") as handle:
            handle.seek(20_000)
            byte = handle.read(1)
            handle.seek(20_000)
            handle.write(bytes([byte[0] ^ 0x01]))
        modified = hash_file(path)
        print(f"  after 1 byte changed {_short(modified)}")
        _report("file with one changed byte matches its hash",
                modified == original, False)
    print()


# --- 3. Packet authentication with HMAC-SHA256 ----------------------------

def make_packet(counter, hmac_key):
    """Build a secure packet in the agreed format and sign it."""
    packet = {
        "type": "message",
        "session_id": "demo-session-01",
        "counter": counter,
        # Placeholders until the AES-GCM module is merged.
        "nonce": encode_bytes(os.urandom(12)),
        "ciphertext": encode_bytes(os.urandom(48)),
        "tag": encode_bytes(os.urandom(16)),
    }
    tag = generate_hmac(get_authenticated_data(packet), hmac_key)
    packet["hmac"] = encode_bytes(tag)
    return packet


def receive(packet, hmac_key, replay):
    """Receiver side: verify the HMAC first, then the counter.

    The counter is only accepted after the HMAC checks out, as
    docs/network_protocol.md requires.
    """
    try:
        received = decode_bytes(packet["hmac"])
    except (KeyError, ValueError, TypeError):
        return False
    if not verify_hmac(get_authenticated_data(packet), hmac_key, received):
        return False
    if not replay.validate_counter(packet["counter"]):
        return False
    replay.accept_counter(packet["counter"])
    return True


def _flip_base64_byte(value):
    raw = bytearray(decode_bytes(value))
    raw[0] ^= 0x01
    return encode_bytes(bytes(raw))


def demo_packets():
    print("3. Packet authentication with HMAC-SHA256")
    hmac_key = os.urandom(32)
    wrong_key = os.urandom(32)

    genuine = make_packet(1, hmac_key)

    # Each tampered copy is checked by a fresh receiver expecting counter 1,
    # so only the HMAC decides the outcome.
    def check(label, packet, key=hmac_key, expected=False):
        _report(label, receive(packet, key, ReplayProtection()), expected)

    check("genuine packet", genuine, expected=True)

    tampered = {
        "ciphertext with one bit flipped": ("ciphertext", _flip_base64_byte),
        "nonce with one bit flipped": ("nonce", _flip_base64_byte),
        "AES tag with one bit flipped": ("tag", _flip_base64_byte),
        "counter changed 1 -> 2": ("counter", lambda v: v + 1),
        "session_id changed": ("session_id", lambda v: "attacker-session"),
        "type changed": ("type", lambda v: "handshake"),
        "HMAC with one bit flipped": ("hmac", _flip_base64_byte),
        "HMAC truncated to 16 bytes": (
            "hmac",
            lambda v: encode_bytes(decode_bytes(v)[:HMAC_SIZE // 2]),
        ),
    }
    for label, (field, change) in tampered.items():
        packet = copy.deepcopy(genuine)
        packet[field] = change(packet[field])
        check(label, packet)

    extra = copy.deepcopy(genuine)
    extra["admin"] = True
    check("extra field added", extra)

    missing = copy.deepcopy(genuine)
    del missing["hmac"]
    check("HMAC field removed", missing)

    check("verified with the wrong HMAC key", genuine, key=wrong_key)

    # Replay: the same genuine packet delivered twice to one receiver.
    replay = ReplayProtection()
    _report("genuine packet, first delivery",
            receive(genuine, hmac_key, replay), True)
    _report("same packet replayed",
            receive(genuine, hmac_key, replay), False)
    _report("next packet (counter 2)",
            receive(make_packet(2, hmac_key), hmac_key, replay), True)
    print()


def main():
    _failures.clear()
    print("Tamper-detection demo\n")
    demo_avalanche()
    demo_file_integrity()
    demo_packets()
    if _failures:
        print(f"{len(_failures)} unexpected outcome(s): {', '.join(_failures)}")
        return 1
    print("All tampering was detected and genuine data was accepted.")
    return 0


if __name__ == "__main__":
    sys.exit(main())

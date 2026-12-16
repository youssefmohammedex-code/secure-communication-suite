"""Benchmark one chat message through the integrated SecureChannel (NFR-P3).

Run from the repository root:

    python -m benchmarks.bench_channel

Writes benchmarks/results/channel.csv in the same format as hashing.csv.
It times, for a 1 KB text message:

- channel_round_trip: SecureChannel.encrypt_message on the sender, then
  decrypt_message on the receiver, with the real counters, replay checks,
  Base64, canonical JSON, AES-256-GCM and HMAC-SHA256. No socket is used,
  so network time is excluded.
- The cryptographic parts of that round trip on their own: AES-GCM
  encryption and decryption, and HMAC generation and verification over a
  packet of the same size.

The share of the round trip taken by AES and HMAC answers NFR-P3: per-message
cost is dominated by AES and HMAC, and RSA is not used after the handshake.
tests/test_secure_channel.py checks that no RSA function is called.
"""

import argparse
import os

from benchmarks.bench_hashing import (
    DEFAULT_REPEATS,
    KB,
    RESULTS_DIR,
    TARGET_SECONDS,
    machine_description,
    measure,
    write_csv,
)
from modules import aes_module, hashing_module
from network.secure_channel import SecureChannel
from network.security_utils import get_authenticated_data

MESSAGE_SIZE = 1 * KB
SESSION_ID = "benchmark-session"


def channel_pair():
    """A sender and a receiver channel with matching directional keys."""
    keys = [os.urandom(32) for _ in range(4)]
    sender = SecureChannel(None, SESSION_ID, keys[0], keys[1], keys[2], keys[3])
    receiver = SecureChannel(None, SESSION_ID, keys[2], keys[3], keys[0], keys[1])
    return sender, receiver, keys


def run(repeats=DEFAULT_REPEATS, target=TARGET_SECONDS,
        output=RESULTS_DIR / "channel.csv", quiet=False):
    machine = machine_description()
    sender, receiver, keys = channel_pair()
    message = "x" * MESSAGE_SIZE
    rows = []

    def add(operation, implementation, func):
        rows.append(measure(operation, implementation, MESSAGE_SIZE, func,
                            repeats, target, machine, quiet))

    # Each round trip uses the next counter, so the replay check passes.
    add("channel_round_trip", "SecureChannel",
        lambda: receiver.decrypt_message(sender.encrypt_message(message)))

    packet = sender.encrypt_message(message)
    authenticated = get_authenticated_data(packet)
    plaintext = message.encode("utf-8")
    sealed = aes_module.encrypt(plaintext, keys[0])
    tag = hashing_module.generate_hmac(authenticated, keys[1])
    add("part_aes_encrypt", "aes_module", lambda: aes_module.encrypt(plaintext, keys[0]))
    add("part_aes_decrypt", "aes_module", lambda: aes_module.decrypt(sealed, keys[0]))
    add("part_hmac_generate", "hashing_module",
        lambda: hashing_module.generate_hmac(authenticated, keys[1]))
    add("part_hmac_verify", "hashing_module",
        lambda: hashing_module.verify_hmac(authenticated, keys[1], tag))

    if not quiet:
        median = {row["operation"]: row["median_us"] for row in rows}
        total = median["channel_round_trip"]
        aes = median["part_aes_encrypt"] + median["part_aes_decrypt"]
        hmac = median["part_hmac_generate"] + median["part_hmac_verify"]
        print(f"AES-GCM {aes / total:.0%}, HMAC {hmac / total:.0%}, "
              f"other {(total - aes - hmac) / total:.0%} of {total:,.1f} us per round trip")

    write_csv(rows, output, quiet)
    return rows


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--repeats", type=int, default=DEFAULT_REPEATS)
    parser.add_argument("--quick", action="store_true",
                        help="short runs, to check the script works")
    parser.add_argument("--output", default=RESULTS_DIR / "channel.csv")
    args = parser.parse_args(argv)

    if args.quick:
        run(repeats=2, target=0.01, output=args.output)
    else:
        run(repeats=args.repeats, output=args.output)


if __name__ == "__main__":
    main()

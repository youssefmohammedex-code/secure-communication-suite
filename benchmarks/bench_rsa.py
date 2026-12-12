"""Benchmark RSA-2048 from the RSA module (Member 3).

Run from the repository root:

    python -m benchmarks.bench_rsa
    python -m benchmarks.plot_results

Times key generation, OAEP encryption and decryption, and PSS signing
and verification, and writes benchmarks/results/rsa.csv.

Key generation searches for random primes, so its time varies a lot
from one key to the next. It is timed one key at a time over many keys,
and the CSV keeps every sample so the spread can be charted.

The other operations are fast enough to loop, and are timed like the
hashing benchmarks: about 0.2 seconds per run, median of several runs.
Every function in rsa_module takes its key as PEM bytes and parses it
on each call, so parsing a key is also timed separately, to show how
much of each operation it accounts for.

Hybrid encryption needs the AES module and is added once it is merged.
"""

import argparse
import csv
import os
import platform
import statistics
import time
from pathlib import Path

import Crypto
from Crypto.PublicKey import RSA

from benchmarks.bench_hashing import (
    DEFAULT_REPEATS,
    RESULTS_DIR,
    TARGET_SECONDS,
    machine_description,
    time_operation,
)
from modules import rsa_module

DEFAULT_KEYGEN_SAMPLES = 30
# A 32-byte AES key: what RSA-OAEP encrypts in the hybrid scheme.
ENCRYPT_SIZE = 32
# A typical chat message for signing (PSS hashes it with SHA-256 first).
SIGN_SIZE = 1024

FIELDS = [
    "operation",
    "size_bytes",
    "sample",
    "loops",
    "time_ms",
    "python",
    "pycryptodome",
    "machine",
]


def build_cases(private_pem, public_pem):
    """Return (operation, input size, callable) for the loopable operations."""
    message = os.urandom(ENCRYPT_SIZE)
    document = os.urandom(SIGN_SIZE)
    ciphertext = rsa_module.encrypt(message, public_pem)
    signature = rsa_module.sign(document, private_pem)
    return [
        ("encrypt", ENCRYPT_SIZE, lambda: rsa_module.encrypt(message, public_pem)),
        ("decrypt", ENCRYPT_SIZE, lambda: rsa_module.decrypt(ciphertext, private_pem)),
        ("sign", SIGN_SIZE, lambda: rsa_module.sign(document, private_pem)),
        ("verify", SIGN_SIZE, lambda: rsa_module.verify(document, signature, public_pem)),
        ("import_public_key", len(public_pem), lambda: RSA.import_key(public_pem)),
        ("import_private_key", len(private_pem), lambda: RSA.import_key(private_pem)),
    ]


def run(keygen_samples=DEFAULT_KEYGEN_SAMPLES, repeats=DEFAULT_REPEATS,
        target=TARGET_SECONDS, output=RESULTS_DIR / "rsa.csv", quiet=False):
    """Time every operation and write one CSV row per sample. Returns the rows."""
    common = {
        "python": platform.python_version(),
        "pycryptodome": Crypto.__version__,
        "machine": machine_description(),
    }
    rows = []

    keys = None
    for sample in range(1, keygen_samples + 1):
        start = time.perf_counter()
        keys = rsa_module.generate_key_pair()
        elapsed = time.perf_counter() - start
        rows.append({"operation": "generate_key_pair", "size_bytes": 0,
                     "sample": sample, "loops": 1,
                     "time_ms": round(elapsed * 1e3, 4), **common})
    if not quiet:
        keygen = [r["time_ms"] for r in rows]
        print(f"{'generate_key_pair':<20} median {statistics.median(keygen):>9,.1f} ms"
              f"   min {min(keygen):,.1f}   max {max(keygen):,.1f}   ({keygen_samples} keys)")

    private_pem, public_pem = keys
    for operation, size, func in build_cases(private_pem, public_pem):
        loops, times = time_operation(func, repeats, target)
        for sample, seconds in enumerate(times, start=1):
            rows.append({"operation": operation, "size_bytes": size,
                         "sample": sample, "loops": loops,
                         "time_ms": round(seconds * 1e3, 4), **common})
        if not quiet:
            median = statistics.median(times) * 1e3
            print(f"{operation:<20} median {median:>9,.3f} ms   {1000 / median:>9,.0f} per second")

    output = Path(output)
    output.parent.mkdir(parents=True, exist_ok=True)
    with open(output, "w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=FIELDS)
        writer.writeheader()
        writer.writerows(rows)
    if not quiet:
        print(f"\nWrote {len(rows)} rows to {output}")
    return rows


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--keys", type=int, default=DEFAULT_KEYGEN_SAMPLES,
                        help="number of key pairs to generate and time")
    parser.add_argument("--repeats", type=int, default=DEFAULT_REPEATS)
    parser.add_argument("--quick", action="store_true",
                        help="one key and short runs, to check the script works")
    parser.add_argument("--output", default=RESULTS_DIR / "rsa.csv")
    args = parser.parse_args(argv)

    if args.quick:
        run(keygen_samples=1, repeats=2, target=0.01, output=args.output)
    else:
        run(keygen_samples=args.keys, repeats=args.repeats, output=args.output)


if __name__ == "__main__":
    main()

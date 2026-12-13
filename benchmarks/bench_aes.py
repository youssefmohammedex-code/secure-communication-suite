"""Benchmark AES-256-GCM (Member 2) and hybrid RSA + AES encryption (Member 3).

Run from the repository root:

    python -m benchmarks.bench_aes
    python -m benchmarks.plot_results

Writes benchmarks/results/aes.csv in the same format as hashing.csv.
It times:

- aes_module.encrypt and decrypt on bytes in memory, 64 B to 10 MB.
- aes_module.encrypt_file and decrypt_file on files of the same sizes.
  These include reading and writing the files.
- rsa_module.hybrid_encrypt and hybrid_decrypt: RSA-OAEP wraps a fresh
  AES key, then AES-GCM encrypts the data.
- The EncryptionWorker thread, encrypting a batch of 1 KB messages taken
  from a queue, against calling encrypt() directly in a loop.
- The cost of protecting one chat message as docs/network_protocol.md
  plans it: AES-GCM encryption, Base64 and canonical JSON, then an
  HMAC-SHA256 over the packet; and the reverse on receipt. The secure
  channel isn't written yet, so this is built from the agreed parts.
"""

import argparse
import os
import tempfile
from queue import Queue

from benchmarks.bench_hashing import (
    DEFAULT_REPEATS,
    DEFAULT_SIZES,
    KB,
    RESULTS_DIR,
    TARGET_SECONDS,
    machine_description,
    measure,
    write_csv,
)
from modules import aes_module, rsa_module
from modules.hashing_module import generate_hmac, verify_hmac
from network.security_utils import decode_bytes, encode_bytes, get_authenticated_data

MESSAGE_SIZE = 1 * KB
WORKER_BATCH = 200


# --- One chat message, as the secure channel is planned to protect it ------

def protect_message(message, aes_key, hmac_key, counter=1):
    """Sender: encrypt, encode, and authenticate one message packet."""
    encrypted = aes_module.encrypt(message, aes_key)
    packet = {
        "type": "message",
        "session_id": "benchmark-session",
        "counter": counter,
        "nonce": encode_bytes(encrypted["nonce"]),
        "ciphertext": encode_bytes(encrypted["ciphertext"]),
        "tag": encode_bytes(encrypted["tag"]),
    }
    packet["hmac"] = encode_bytes(generate_hmac(get_authenticated_data(packet), hmac_key))
    return packet


def open_message(packet, aes_key, hmac_key):
    """Receiver: check the HMAC, then decode and decrypt."""
    if not verify_hmac(get_authenticated_data(packet), hmac_key,
                       decode_bytes(packet["hmac"])):
        raise ValueError("HMAC check failed")
    return aes_module.decrypt({name: decode_bytes(packet[name])
                               for name in ("nonce", "ciphertext", "tag")}, aes_key)


def message_parts(message, aes_key, hmac_key):
    """The sender's three steps as separate callables, to time each one."""
    encrypted = aes_module.encrypt(message, aes_key)
    packet = {
        "type": "message", "session_id": "benchmark-session", "counter": 1,
        **{name: encode_bytes(value) for name, value in encrypted.items()},
    }
    authenticated = get_authenticated_data(packet)

    def encode():
        fields = {name: encode_bytes(value) for name, value in encrypted.items()}
        return get_authenticated_data({"type": "message",
                                       "session_id": "benchmark-session",
                                       "counter": 1, **fields})

    return [
        ("message_part_aes", lambda: aes_module.encrypt(message, aes_key)),
        ("message_part_encode", encode),
        ("message_part_hmac", lambda: generate_hmac(authenticated, hmac_key)),
    ]


# --- EncryptionWorker -------------------------------------------------------

def worker_batch(messages, key):
    """Encrypt every message through one EncryptionWorker thread."""
    jobs, results = Queue(), Queue()
    worker = aes_module.EncryptionWorker(jobs, results, key)
    worker.start()
    for message in messages:
        jobs.put(message)
    jobs.put(None)
    worker.join()
    return [results.get() for _ in messages]


def direct_batch(messages, key):
    return [aes_module.encrypt(message, key) for message in messages]


# --- Runner -------------------------------------------------------------------

def run(sizes=DEFAULT_SIZES, repeats=DEFAULT_REPEATS, target=TARGET_SECONDS,
        output=RESULTS_DIR / "aes.csv", quiet=False, worker_batch_size=WORKER_BATCH):
    machine = machine_description()
    key = os.urandom(32)
    hmac_key = os.urandom(32)
    private_pem, public_pem = rsa_module.generate_key_pair()
    rows = []

    def add(operation, implementation, size, func):
        rows.append(measure(operation, implementation, size, func,
                            repeats, target, machine, quiet))

    with tempfile.TemporaryDirectory() as folder:
        plain_path = os.path.join(folder, "plain.bin")
        sealed_path = os.path.join(folder, "sealed.bin")
        opened_path = os.path.join(folder, "opened.bin")
        for size in sizes:
            data = os.urandom(size)
            encrypted = aes_module.encrypt(data, key)
            hybrid = rsa_module.hybrid_encrypt(data, public_pem)
            with open(plain_path, "wb") as handle:
                handle.write(data)
            aes_module.encrypt_file(plain_path, sealed_path, key)

            # Default arguments bind this size's data to each callable.
            add("aes_encrypt", "aes_module", size,
                lambda d=data: aes_module.encrypt(d, key))
            add("aes_decrypt", "aes_module", size,
                lambda e=encrypted: aes_module.decrypt(e, key))
            add("encrypt_file", "aes_module", size,
                lambda: aes_module.encrypt_file(plain_path, sealed_path, key))
            add("decrypt_file", "aes_module", size,
                lambda: aes_module.decrypt_file(sealed_path, opened_path, key))
            add("hybrid_encrypt", "rsa_module", size,
                lambda d=data: rsa_module.hybrid_encrypt(d, public_pem))
            add("hybrid_decrypt", "rsa_module", size,
                lambda h=hybrid: rsa_module.hybrid_decrypt(h, private_pem))

    # One chat message: whole send and receive, and the send split into parts.
    message = os.urandom(MESSAGE_SIZE)
    packet = protect_message(message, key, hmac_key)
    add("message_send", "estimate", MESSAGE_SIZE,
        lambda: protect_message(message, key, hmac_key))
    add("message_receive", "estimate", MESSAGE_SIZE,
        lambda: open_message(packet, key, hmac_key))
    for operation, func in message_parts(message, key, hmac_key):
        add(operation, "estimate", MESSAGE_SIZE, func)

    # EncryptionWorker against direct calls; rows are per message.
    messages = [os.urandom(MESSAGE_SIZE) for _ in range(worker_batch_size)]
    for operation, batch in (("worker_encrypt", worker_batch),
                             ("direct_encrypt", direct_batch)):
        row = measure(operation, "aes_module", MESSAGE_SIZE * worker_batch_size,
                      lambda b=batch: b(messages, key), repeats, target, machine, True)
        for field in ("median_us", "min_us", "stdev_us"):
            row[field] = round(row[field] / worker_batch_size, 3)
        row["size_bytes"] = MESSAGE_SIZE
        rows.append(row)
        if not quiet:
            print(f"{operation:<16} {'aes_module':<15} {'1 KB':>7}"
                  f"  {row['median_us']:>12,.1f} us per message (batch of {worker_batch_size})")

    write_csv(rows, output, quiet)
    return rows


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--repeats", type=int, default=DEFAULT_REPEATS)
    parser.add_argument("--quick", action="store_true",
                        help="small sizes and short runs, to check the script works")
    parser.add_argument("--output", default=RESULTS_DIR / "aes.csv")
    args = parser.parse_args(argv)

    if args.quick:
        run([64, 1 * KB], repeats=2, target=0.01, output=args.output, worker_batch_size=5)
    else:
        run(repeats=args.repeats, output=args.output)


if __name__ == "__main__":
    main()

# Benchmarks

For integrated measurements, use [Phase C results](../docs/phase-c/performance.md) and
[reproduction commands](../docs/phase-c/reproduce.md). The earlier measurements below are
historical. Their modeled chat costs are separate from the measured encrypted TCP exchanges.

Performance measurements for the report. They are not part of CI, because timings depend on the machine.

## Running

From the repository root:

```
python -m benchmarks.bench_hashing          # writes results/hashing.csv (about 1 minute)
pip install -r benchmarks/requirements.txt  # matplotlib, for the charts only
python -m benchmarks.plot_results           # writes the charts and table
```

`python -m benchmarks.bench_hashing --quick` checks the script works in a second. CI runs the same check through `tests/test_benchmarks.py`.

For report numbers, close other programs and plug in the laptop. Each figure is the median of 7 runs. Each run loops the operation for about 0.2 seconds, so short operations are not lost in timer noise.

## Results (hashing)

| File | Contents |
|---|---|
| `results/hashing.csv` | Every measurement, with the Python, PyCryptodome and machine details |
| `results/hashing_table.md` | Time per call and throughput for each operation and size |
| `results/hashing_throughput.png` | Throughput against input size |
| `results/hashing_vs_stdlib.png` | `hashing_module` (PyCryptodome) against Python's `hashlib` and `hmac` |

What the results show (Python 3.12, PyCryptodome 4.7, Windows 11, AMD Ryzen):

- For large inputs, SHA-256 and HMAC-SHA256 both reach about 1,750 MB/s. A 10 MB file hashes in under 9 ms.
- For a chat-sized packet (1 KB), computing or verifying its HMAC takes about 25 µs. That is far below network delay, so packet authentication adds no noticeable cost.
- PyCryptodome has a fixed cost per call of a few microseconds; for HMAC it is about 20 µs. Python's standard library is several times faster on small inputs, and within about 10% on large ones. We use PyCryptodome because the project requires it, and the difference doesn't matter at chat message rates.
- `hash_file` is slower than hashing bytes already in memory, because it opens the file and reads it in 64 KB chunks.

## Results (RSA)

```
python -m benchmarks.bench_rsa              # writes results/rsa.csv (about 30 seconds)
python -m benchmarks.plot_results
```

| File | Contents |
|---|---|
| `results/rsa.csv` | Every sample, one row each, with the machine details |
| `results/rsa_table.md` | Median time and operations per second for each operation |
| `results/rsa_operations.png` | Encrypt, verify, decrypt and sign, split into key parsing and the RSA work |
| `results/rsa_keygen.png` | The time of each of 30 key generations |

What the results show (same machine):

- Public-key operations are fast: OAEP encryption of a 32-byte AES key takes 0.29 ms, and PSS verification 0.27 ms.
- Private-key operations take about 14 ms each, decryption and signing alike.
- About 12.8 ms of those 14 ms is spent parsing the private key from PEM, not on RSA itself. `rsa_module` takes keys as PEM bytes and parses them on every call. Parsing a public key takes only 0.13 ms. If private-key calls ever become frequent (for example, signing every message), keeping the parsed key would make them about ten times faster. That is a change for Member 3's module, not something the benchmark changes.
- Key generation takes 173 ms at the median but ranged from 26 ms to 730 ms over 30 keys, because finding large random primes takes a variable number of attempts. It happens once per user or server, so this doesn't affect chatting.
- In the secure channel, RSA is used only at the start of a session, so even 14 ms per handshake is not noticeable. Every message afterwards uses AES and HMAC.

Run with `--keys 100` for a smoother key generation spread; it takes a few minutes.

## Results (AES, hybrid encryption and chat messages)

```
python -m benchmarks.bench_aes              # writes results/aes.csv (about 1 minute)
python -m benchmarks.plot_results
```

| File | Contents |
|---|---|
| `results/aes.csv` | Every measurement, in the same format as `hashing.csv` |
| `results/aes_table.md` | AES, file, hybrid, chat message and worker numbers |
| `results/aes_throughput.png` | AES-GCM in memory, on files, and hybrid encryption, against input size |
| `results/message_cost.png` | Where the time goes when sending one 1 KB chat message |

What the results show (same machine):

- AES-256-GCM reaches about 1,400 MB/s on large data, close to SHA-256. Each call has a fixed cost of about 50 µs, mostly setting up the cipher, so a 1 KB message takes 53 µs. Decryption takes the same time as encryption.
- File encryption has a fixed cost of 1.5 to 2 ms, for creating the temporary file and renaming it into place. This is what lets `aes_module` avoid leaving a half-written file behind. At 10 MB it reaches about 450 MB/s, limited by reading and writing the disk.
- Hybrid encryption costs about 0.3 ms more than AES alone, for wrapping the key with RSA. Hybrid decryption takes about 13 ms whatever the size, because it parses the RSA private key (see the RSA results).
- Sending one 1 KB chat message the way `docs/network_protocol.md` plans it costs about 100 µs, and receiving one also costs about 100 µs. That's roughly 10,000 messages a second, far more than chat needs. AES takes about half of it, the HMAC a quarter, and encoding the rest. The secure channel isn't written yet, so this figure is built from the agreed parts and should be re-measured after integration.
- `EncryptionWorker` adds about 16% per message (62 µs against 53 µs) for passing work through a queue to another thread. Python runs one thread at a time for this kind of work, so the worker doesn't make encryption faster. Its use is keeping the interface responsive while encryption runs in the background.

## Results (integrated secure channel)

```
python -m benchmarks.bench_channel          # writes results/channel.csv (a few seconds)
```

This times one 1 KB text message through the real `SecureChannel`: `encrypt_message` on the sender, then `decrypt_message` on the receiver, with counters, replay checks, Base64, canonical JSON, AES-256-GCM and HMAC-SHA256. No socket is used, so network time is excluded. It then times the AES and HMAC calls on their own.

| File | Contents |
|---|---|
| `results/channel.csv` | The round trip and its four cryptographic parts, in the same format as `hashing.csv` |

What the results show (same machine, 16 December 2026):

- A send plus receive takes about 205 µs, so one core can protect roughly 5,000 messages a second in each direction.
- AES-GCM encryption and decryption take 53% of that, and HMAC generation and verification 24%. Together they are about three quarters of the cost. The rest is encoding, counters and packet checks.
- RSA takes no time per message. It is used only in the handshake and the optional RSA login. `tests/test_secure_channel.py::test_messages_use_no_rsa` fails if any RSA function is called while messages are exchanged.
- The pre-integration estimate above (about 100 µs each way, AES half and HMAC a quarter) matches the integrated channel. This answers NFR-P3.

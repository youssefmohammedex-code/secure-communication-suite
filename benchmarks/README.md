# Benchmarks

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

## Planned

AES-256-GCM and hybrid encryption benchmarks will be added in the same format once the AES module is merged.

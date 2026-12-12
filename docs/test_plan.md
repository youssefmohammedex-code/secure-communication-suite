# Test Plan

Owner: Member 4 (hashing and testing lead). Status as of 8 December 2026.

This plan lists every test in the repository and the security requirement each one checks. It also lists the tests each module still needs. Module owners write the tests for their own module. Member 4 keeps this document current, runs the full suite before integration, and collects the results for the report.

## 1. How to run

From the repository root, with the packages in `requirements.txt` installed:

```
python -m pytest -v
python -m pytest --cov=modules --cov=network --cov-report=term-missing
python -m scripts.tamper_demo
```

CI runs the lint check and the full suite with coverage on every pull request. A pull request can't be merged until the `tests` check passes.

## 2. Kinds of test

| Kind | What it checks | Where |
|---|---|---|
| Unit | Each function against its interface in `docs/interfaces.md`, including published test vectors where they exist | `tests/test_<module>.py` |
| Negative (security) | Tampered, replayed, malformed or wrongly keyed data is rejected | Same files; test names start with `test_..._rejects_` or describe the attack |
| Integration | Modules working together over a real socket: handshake, encrypted messages, replay rejection | `tests/test_integration.py` |
| Demo | Tamper detection shown end to end for the presentation | `scripts/tamper_demo.py`, run by `tests/test_tamper_demo.py` |
| Performance | Timing of hashing, HMAC, AES and RSA operations for the report | `benchmarks/` (section 7) |

## 3. Current inventory

`pytest` collects 101 tests: 96 pass and 5 are skipped.

| File | Owner | Tests | Status | Covers |
|---|---|---|---|---|
| `test_environment.py` | Member 1 | 1 | Pass | PyCryptodome is installed and AES works |
| `test_hashing.py` | Member 4 | 49 | Pass | SHA-256 (FIPS 180-2 vectors), file hashing, HMAC-SHA256 (RFC 4231 vectors), tamper and wrong-key rejection, constant-time comparison, packet HMAC round trip |
| `test_tamper_demo.py` | Member 4 | 3 | Pass | The demo detects every tampering case and accepts genuine data |
| `test_benchmarks.py` | Member 4 | 4 | Pass | The hashing and RSA benchmarks run and write valid CSVs (speed is not checked) |
| `test_rsa.py` | Member 3 | 18 | 13 pass, 5 skip | RSA-OAEP round trip and limits, wrong key, invalid ciphertext, PSS signatures. The 5 hybrid tests skip until the AES module is merged |
| `test_network.py` | Member 1 | 7 | Pass | Length-prefixed packet framing, Unicode, closed connection, size and type limits |
| `test_replay_protection.py` | Member 1 | 9 | Pass | Counters: duplicate, old, out-of-order and invalid values rejected; directions independent |
| `test_security_utils.py` | Member 1 | 10 | Pass | Base64 encoding, canonical JSON, the HMAC field excluded from authenticated data |
| `test_aes.py` | Member 2 | 0 | Empty | Waiting for the AES module |
| `test_key_management.py` | Member 5 | 0 | Empty | Waiting for the key management module |
| `test_authentication.py` | Member 6 | 0 | Empty | Waiting for the authentication module |
| `test_integration.py` | Member 1 + Member 4 | 0 | Empty | Written after the modules are merged |

## 4. Requirements and the tests that check them

Requirements come from `docs/interfaces.md` and `docs/network_protocol.md`. "Planned" means a test is still needed.

| Requirement | Test |
|---|---|
| SHA-256 output is correct | `test_sha256_known_vectors`, `test_sha256_matches_standard_library` |
| A one-bit change in data changes the hash | `test_sha256_one_bit_change_changes_digest`, `test_hash_file_detects_tampered_file` |
| HMAC-SHA256 output is correct and 32 bytes | `test_generate_hmac_rfc4231_vectors`, `test_generate_hmac_returns_32_bytes` |
| HMAC verification is constant time | `test_verify_hmac_uses_constant_time_compare` |
| Modified packets are rejected by their HMAC | `test_verify_hmac_rejects_modified_message`, `test_packet_authentication_round_trip`, `test_modified_packet`, tamper demo |
| Every field except `hmac` is authenticated | `test_hmac_exclusion`, tamper demo (each field changed in turn) |
| A wrong HMAC key is rejected | `test_verify_hmac_rejects_wrong_key` |
| Duplicate, old and unexpected counters are rejected | `test_duplicate_counter`, `test_old_counter`, `test_out_of_order_counter` |
| Counters change only after verification | `test_validation_does_not_update_counter` |
| Directions use independent counters | `test_independent_connections` |
| RSA-OAEP rejects a wrong key and invalid ciphertext | `test_oaep_rejects_wrong_private_key`, `test_oaep_rejects_invalid_ciphertext` |
| An invalid PSS signature returns False | `test_pss_rejects_modified_message_signature_and_wrong_key` |
| AES-GCM rejects a modified tag or ciphertext | Planned (Member 2); `test_hybrid_rejects_tampered_fields` once AES is merged |
| Each encryption uses a fresh nonce | Planned (Member 2) |
| AES and HMAC keys are separate and 32 bytes | Planned (Member 5) |
| Private keys are stored encrypted; expired keys are rejected | Planned (Member 5) |
| Public keys are checked against trusted fingerprints | Planned (Member 5, Member 1) |
| Passwords use salted PBKDF2-SHA256; accounts lock out | Planned (Member 6) |
| Challenges are fresh and single-use | Planned (Member 6) |
| End-to-end encrypted chat over TCP | Planned (integration) |

## 5. Tests each module still needs

These follow the interfaces in `docs/interfaces.md`. Each owner adds them in their own pull request.

**AES (Member 2), `test_aes.py`**
- Encrypt then decrypt returns the original data, including empty and large inputs.
- Nonce is 12 bytes, tag is 16 bytes, and two encryptions of the same data give different nonces and ciphertexts.
- Decryption raises `ValueError` when the ciphertext, nonce or tag is modified, or when the key is wrong.
- Keys that are not 32 bytes are rejected.
- `encrypt_file` and `decrypt_file` round-trip a file; a modified encrypted file is rejected.
- `EncryptionWorker` processes jobs on its thread and returns the same results as direct calls.

**Key management (Member 5), `test_key_management.py`**
- Session keys are 32 bytes and the AES and HMAC keys differ.
- `save_key` then `load_key` with the right password returns the key; a wrong password fails.
- The saved file does not contain the key in plain form.
- Fingerprints are stable for one key and differ between keys; `verify_fingerprint` rejects a mismatch.
- `rotate_key` produces a new key; `is_key_expired` and loading reject expired keys.
- Tests write to a temporary folder, never to the repository.

**Authentication (Member 6), `test_authentication.py`**
- Register then log in succeeds; a wrong password fails; a duplicate username is refused.
- Stored passwords are salted PBKDF2 hashes: two users with the same password get different hashes.
- Repeated wrong passwords lock the account.
- A challenge signed with the user's private key verifies; a reused challenge, a modified challenge or another user's key fails.
- `validate_session` accepts a token from `create_session` and rejects a made-up one.

**Integration (Member 1 and Member 4), `test_integration.py`**
- Server and client complete the handshake on a local port and exchange messages in both directions.
- A packet modified in transit is rejected and the connection stays safe.
- A replayed packet is rejected.
- A client with the wrong server fingerprint refuses to connect.
- Messages before authentication are refused.

## 6. Coverage

Coverage on 8 December 2026, measured over `modules`, `network` and `scripts`:

| File | Coverage |
|---|---|
| `modules/hashing_module.py` | 100% |
| `modules/rsa_module.py` | 89% (the remaining lines need AES) |
| `network/protocol.py`, `replay_protection.py`, `security_utils.py` | 100% |
| `network/client.py`, `server.py`, `handshake.py`, `secure_channel.py` | 0% (covered by integration tests later) |
| Total | 62% |

Target: at least 80% line coverage of `modules/`. CI will enforce it with `--cov-fail-under` once the AES and key management modules are merged. Until then the empty modules would make the number meaningless.

## 7. Performance

`benchmarks/` times each operation many times and writes the results to CSV. Charts and tables for the report are drawn from the CSV with matplotlib. The benchmarks are not part of CI, because their timings depend on the machine. `tests/test_benchmarks.py` only checks that the script runs. See `benchmarks/README.md` for how to run them and what the results show.

| Operations | Status |
|---|---|
| SHA-256, file hashing, HMAC-SHA256 generate and verify, 64 B to 10 MB, against Python's standard library | Done |
| AES-256-GCM encryption and decryption over the same sizes | After the AES module is merged |
| RSA-2048 key generation, encryption, decryption, signing and verification, with PEM key parsing timed separately | Done |
| Hybrid encryption for a typical chat message | After the AES module is merged |

## 8. Rules for tests

- Every pull request that adds code adds tests for it.
- Tests generate their own keys and data at run time. No real keys, passwords or credentials are committed.
- Tests don't print keys or other secret material.
- Files are written only to pytest's temporary folders.
- A test that needs another member's unmerged module is skipped with a reason, not deleted.

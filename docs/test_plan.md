> For Phase B regression counts, current security coverage and the real accept-loop suite see
> [Phase B verification](phase-b.md). Earlier module counts below describe their original milestones.

# Test Plan

Owner: Member 4 (hashing and testing lead). Status as of 13 December 2026.

This plan lists every test in the repository and the security requirement each one checks. It also lists the tests each module still needs. Module owners write the tests for their own module. Member 4 keeps this document current, runs the full suite before integration, and collects the results for the report.

## 1. How to run

From the repository root, with the packages in `requirements.txt` installed:

```
python -m pytest -v
python -m pytest --cov=modules --cov=network --cov=ui --cov-report=term-missing
python -m scripts.tamper_demo
```

CI runs the lint check and the full suite with coverage on every pull request. A pull request can't be merged until the `tests` check passes.

## 2. Kinds of test

| Kind | What it checks | Where |
|---|---|---|
| Unit | Each function against its interface in `docs/interfaces.md`, including published test vectors where they exist | `tests/test_<module>.py` |
| Negative (security) | Tampered, replayed, malformed or wrongly keyed data is rejected | Same files; test names start with `test_..._rejects_` or describe the attack |
| Integration | Modules working together over a real socket: handshake, encrypted messages, replay rejection | `tests/test_phase_b.py`, `tests/test_secure_client.py`, `tests/test_secure_server.py`, `tests/test_phase_c.py` |
| Demo | Tamper detection shown end to end for the presentation | `scripts/tamper_demo.py`, run by `tests/test_tamper_demo.py` |
| Performance | Timing of hashing, HMAC, AES and RSA operations for the report | `benchmarks/` (section 7) |

## 3. Historical module inventory

`pytest` collects 218 tests and all of them pass locally. None are skipped now that the AES module is merged. On CI, which has no display, the GUI window tests are skipped.

| File | Owner | Tests | Status | Covers |
|---|---|---|---|---|
| `test_environment.py` | Member 1 | 1 | Pass | PyCryptodome is installed and AES works |
| `test_aes.py` | Member 2 | 19 | Pass | AES-256-GCM round trip with a fresh nonce, a published test vector, tampered and malformed data and missing tags rejected, wrong keys, file round trip, a failed decryption leaving the destination untouched, the worker thread |
| `test_rsa.py` | Member 3 | 18 | Pass | RSA-OAEP round trip and limits, wrong key, invalid ciphertext, PSS signatures, hybrid RSA + AES encryption and its tamper checks |
| `test_hashing.py` | Member 4 | 49 | Pass | SHA-256 (FIPS 180-2 vectors), file hashing, HMAC-SHA256 (RFC 4231 vectors), tamper and wrong-key rejection, constant-time comparison, packet HMAC round trip |
| `test_tamper_demo.py` | Member 4 | 3 | Pass | The demo detects every tampering case and accepts genuine data |
| `test_benchmarks.py` | Member 4 | 8 | Pass | The hashing, RSA and AES benchmarks run and write valid CSVs (speed is not checked); the benchmark's message packet round-trips and rejects tampering |
| `test_authentication.py` | Member 6 | 31 | Pass | Registration and login, salted password hashes, lockout and its expiry, fresh single-use challenges, a user's key bound to that user, sessions and their expiry |
| `test_cli.py` | Member 6 | 27 | Pass | Command-line register, login, lockout and challenge flows, the message loop, the demos, and that passwords and keys are never printed |
| `test_gui.py` | Member 6 | 36 | Pass | The GUI controller's register, login, challenge, send and demo actions, and the window flows (skipped without a display) |
| `test_network.py` | Member 1 | 7 | Pass | Length-prefixed packet framing, Unicode, closed connection, size and type limits |
| `test_replay_protection.py` | Member 1 | 9 | Pass | Counters: duplicate, old, out-of-order and invalid values rejected; directions independent |
| `test_security_utils.py` | Member 1 | 10 | Pass | Base64 encoding, canonical JSON, the HMAC field excluded from authenticated data |
| `test_key_management.py` | Member 5 | 0 | Empty | Waiting for the key management module (due 13 December) |
| Integration (original plan) | Member 1 + Member 4 | 0 | Planned at this milestone | See the implemented suites in section 5 below |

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
| AES-GCM output is correct | `test_decrypts_known_aes_256_gcm_vector` |
| AES-GCM rejects a modified tag or ciphertext | `test_rejects_tampered_message`, `test_rejects_missing_tag`, `test_hybrid_rejects_tampered_fields` |
| AES rejects keys that are not 32 bytes, and wrong keys | `test_rejects_incorrect_keys` |
| Each encryption uses a fresh nonce | `test_message_round_trip_and_fresh_nonce` |
| A failed file decryption publishes no plaintext | `test_file_failure_preserves_destination` |
| Hybrid encryption wraps a fresh AES key with RSA-OAEP | `test_hybrid_round_trip_with_fresh_aes_keys` |
| Passwords use salted PBKDF2-SHA256 and are not stored in plain form | `test_password_hash_is_salted_and_not_stored_plainly` |
| Accounts lock after repeated failures | `test_account_locks_after_repeated_failures`, `test_lockout_expires_after_cooldown` |
| Challenges are fresh and single-use | `test_challenges_are_fresh_and_sized`, `test_challenge_is_single_use`, `test_challenge_expires` |
| A user's public key is bound to that user | `test_public_key_binds_to_registered_user`, `test_authenticate_challenge_rejects_other_users_key` |
| Sessions are created and validated by the server, and expire | `test_create_and_validate_session`, `test_session_expires`, `test_validate_rejects_unknown_or_bad_tokens` |
| AES and HMAC keys are separate and 32 bytes | Planned (Member 5) |
| Private keys are stored encrypted; expired keys are rejected | Planned (Member 5) |
| Public keys are checked against trusted fingerprints | Planned (Member 5, Member 1) |
| End-to-end encrypted chat over TCP | `test_phase_b.py`, `test_secure_client.py`, `test_secure_server.py` |

## 5. Module test objectives and implemented integration checks

These follow the interfaces in `docs/interfaces.md`. Each owner adds them in their own pull request. The AES (Member 2) and authentication (Member 6) tests are now merged and cover what this section asked for.

**Key management (Member 5), `test_key_management.py`**
- Session keys are 32 bytes and the AES and HMAC keys differ.
- `save_key` then `load_key` with the right password returns the key; a wrong password fails.
- The saved file does not contain the key in plain form.
- Fingerprints are stable for one key and differ between keys; `verify_fingerprint` rejects a mismatch.
- `rotate_key` produces a new key; `is_key_expired` and loading reject expired keys.
- Tests write to a temporary folder, never to the repository.

**Integration (Member 1 and Member 4)**

`tests/test_phase_b.py` exercises the listening server and client workflows. `tests/test_secure_client.py` and `tests/test_secure_server.py` check both endpoints. `tests/test_phase_c.py` covers frame deadlines, identity startup and other hardening regressions.

- Server and client complete the handshake on a local port and exchange messages in both directions.
- A packet modified in transit is rejected and the connection stays safe.
- A replayed packet is rejected.
- A client with the wrong server fingerprint refuses to connect.
- Messages before authentication are refused.

## 6. Coverage

Line coverage on 13 December 2026:

| File | Coverage |
|---|---|
| `modules/hashing_module.py` | 100% |
| `modules/rsa_module.py` | 98% |
| `modules/authentication.py` | 97% |
| `modules/aes_module.py` | 96% |
| `modules/key_management.py` | Empty |
| `network/protocol.py`, `replay_protection.py`, `security_utils.py` | 100% |
| `network/client.py`, `server.py`, `handshake.py`, `secure_channel.py` | 0% (integration tests will cover these) |
| `ui/demos.py` | 97% |
| `ui/gui.py` | 88% (locally; less on CI, where window tests are skipped) |
| `ui/cli.py` | 80% |

The modules written so far average 97%. The target is at least 80% line coverage of `modules/`. CI will enforce it with `--cov-fail-under` once the key management module is merged, because an empty file would make the number meaningless.

## 7. Performance

`benchmarks/` times each operation many times and writes the results to CSV. Charts and tables for the report are drawn from the CSV with matplotlib. The benchmarks are not part of CI, because their timings depend on the machine. `tests/test_benchmarks.py` only checks that the script runs. See `benchmarks/README.md` for how to run them and what the results show.

| Operations | Status |
|---|---|
| SHA-256, file hashing, HMAC-SHA256 generate and verify, 64 B to 10 MB, against Python's standard library | Done |
| RSA-2048 key generation, encryption, decryption, signing and verification, with PEM key parsing timed separately | Done |
| AES-256-GCM encryption and decryption, in memory and on files, 64 B to 10 MB | Done |
| Hybrid RSA + AES encryption and decryption over the same sizes | Done |
| One 1 KB chat message protected as `docs/network_protocol.md` plans it (AES-GCM, encoding, HMAC), split into its steps | Done (estimate until the secure channel is written) |
| `EncryptionWorker` against direct `encrypt()` calls | Done |
| The real secure channel, end to end | After integration |

## 8. Rules for tests

- Every pull request that adds code adds tests for it.
- Tests generate their own keys and data at run time. No real keys, passwords or credentials are committed.
- Tests don't print keys or other secret material.
- Files are written only to pytest's temporary folders.
- A test that needs another member's unmerged module is skipped with a reason, not deleted.

# Test Plan

Owner: Member 4 (hashing and testing lead). Status as of 16 December 2026, after the final integration (pull request #17).

This plan lists every test in the repository, the requirement each one checks, how coverage is enforced, and what still needs a person rather than a test. Module owners write the tests for their own module. Member 4 keeps this document current and collects the results for the report.

Related records from the integration work:

- [Phase B verification](phase-b.md): the real server accept loop and regression runs.
- [Phase C verification](phase-c/README.md): the full requirement traceability ([traceability.csv](phase-c/traceability.csv)), the security review, the measured performance of the real system, and the manual acceptance checklist.

## 1. How to run

From the repository root, with the packages in `requirements.txt` installed:

```
python -m pytest -v
python -m pytest --cov=. --cov-report=term-missing
python -m coverage report --include="modules/*,network/*,ui/*" --fail-under=80
python -m scripts.tamper_demo
python -m scripts.md5_vs_sha256_demo
```

CI runs on every pull request and on every push to `main`. It fails if any of these happen:

- The lint check finds a syntax error or an undefined name.
- Any test fails.
- Any test is skipped. CI runs the GUI tests on a virtual display, so nothing needs skipping.
- Line coverage of the application code (`modules/`, `network/`, `ui/`) falls below 80%.

A pull request can't be merged until the `tests` check passes.

## 2. Kinds of test

| Kind | What it checks | Where |
|---|---|---|
| Unit | Each function against its interface in `docs/interfaces.md`, with published test vectors where they exist (FIPS 180-2 for SHA-256, RFC 4231 for HMAC, a published AES-GCM vector) | `test_hashing.py`, `test_aes.py`, `test_rsa.py`, `test_key_management.py`, `test_authentication.py`, `test_security_utils.py`, `test_replay_protection.py`, `test_network.py` |
| Negative (security) | Tampered, replayed, reflected, malformed, plaintext or wrongly keyed data is rejected, and fails closed | Every security module's file, and especially `test_secure_channel.py` and `test_handshake.py` |
| Integration | Real client and server over TCP on the local machine: handshake, encrypted messages, accounts, many clients | `test_secure_client.py`, `test_secure_server.py`, `test_phase_b.py`, `test_phase_c.py` |
| Interface | The command line and the GUI driving the real client | `test_cli.py`, `test_gui.py` |
| Demo | Tamper detection and the MD5 collision, shown end to end for the presentation | `scripts/tamper_demo.py`, `scripts/md5_vs_sha256_demo.py`, run by `test_tamper_demo.py` and `test_md5_demo.py` |
| Performance | Timing of every cryptographic operation and of the real secure channel, for the report | `benchmarks/` (section 6) |

## 3. Inventory

`pytest` collects **446 tests and all of them pass**, with none skipped (16 December 2026).

| File | Owner | Tests | Covers |
|---|---|---|---|
| `test_environment.py` | Member 1 | 1 | PyCryptodome is installed and AES works |
| `test_aes.py` | Member 2 | 19 | AES-256-GCM round trip with a fresh nonce, a published test vector, tampered and malformed data and missing tags rejected, wrong keys, file round trip, a failed decryption leaving the destination untouched, the worker thread |
| `test_rsa.py` | Member 3 | 18 | RSA-OAEP round trip and limits, wrong key, invalid ciphertext, PSS signatures, hybrid RSA + AES encryption and its tamper checks |
| `test_hashing.py` | Member 4 | 49 | SHA-256 (FIPS 180-2 vectors), file hashing, HMAC-SHA256 (RFC 4231 vectors), tamper and wrong-key rejection, constant-time comparison, packet HMAC round trip |
| `test_tamper_demo.py` | Member 4 | 3 | The tamper demo detects every change to a packet or file and accepts genuine data |
| `test_md5_demo.py` | Member 4 | 6 | The MD5 collision pair is real, SHA-256 tells the pair apart, and the demo runs with the expected outcomes |
| `test_benchmarks.py` | Member 4 | 10 | The hashing, RSA and AES benchmarks run and write valid CSVs (speed is not checked) |
| `test_key_management.py` | Member 5, extended by Member 1 | 45 | Session keys, password-encrypted storage, tampered or renamed records, unsafe key names, fingerprints, rotation, expiry, RSA private key storage, deletion |
| `test_authentication.py` | Member 6 | 31 | Registration and login, salted password hashes, lockout and its expiry, fresh single-use challenges, a user's key bound to that user, sessions and their expiry |
| `test_cli.py` | Member 6 | 29 | Command-line register, login, lockout and challenge flows, the message loop, the demos, and that passwords and keys are never printed |
| `test_gui.py` | Member 6 | 39 | The GUI controller's actions and the real window flows |
| `test_network.py` | Member 1 | 7 | Length-prefixed packet framing, Unicode, closed connection, size and type limits |
| `test_replay_protection.py` | Member 1 | 9 | Counters: duplicate, old, out-of-order and invalid values rejected; directions independent |
| `test_security_utils.py` | Member 1 | 10 | Base64 encoding, canonical JSON, the HMAC field excluded from authenticated data |
| `test_secure_channel.py` | Member 1 | 47 | Encrypted round trips both ways, no plaintext on the wire, fresh nonces, every field tampered, replayed, reordered and reflected packets, wrong keys, a bad HMAC not consuming a counter |
| `test_handshake.py` | Member 1 | 27 | The RSA-OAEP handshake: separate keys each way, wrong or missing fingerprint, replayed key exchange, modified confirmations, bad versions and ciphertexts, timeouts |
| `test_server_identity.py` | Member 1 | 12 | The server's stored RSA identity: encrypted at rest, wrong password, corrupted or wrong key types refused |
| `test_secure_client.py` | Member 1 | 42 | The real client against a real server: connecting, messages, fingerprints, disconnects, malformed replies, many clients, the account lifecycle, remote lockout, RSA login, encrypted credentials on the wire |
| `test_secure_server.py` | Member 1 | 18 | The encrypted server: wrong fingerprint and plaintext clients refused, tampered and replayed packets rejected, encrypted replies, independent connections |
| `test_phase_b.py` | Member 1 | 18 | The real accept loop end to end: lifecycle, untrusted and plaintext clients, two clients with interruption, the CLI and GUI controller, expired sessions |
| `test_phase_c.py` | Member 1 | 6 | Fail-closed hardening: frame deadlines, locked password work, ambiguous keystores, key binding, identity startup, Ctrl+C shutdown of the console server |

## 4. Requirements and the tests that check them

Requirements come from `docs/interfaces.md`, `docs/network_protocol.md` and `docs/requirements.md`. The complete list of 87 requirements, with their status, is in [traceability.csv](phase-c/traceability.csv). This table covers the security requirements.

| Requirement | Tests |
|---|---|
| SHA-256 output is correct | `test_sha256_known_vectors`, `test_sha256_matches_standard_library` |
| A one-bit change in data changes the hash | `test_sha256_one_bit_change_changes_digest`, `test_hash_file_detects_tampered_file` |
| SHA-256, not MD5: MD5 collisions are real and SHA-256 catches them | `test_collision_pair_is_a_real_md5_collision`, `test_sha256_tells_the_collision_pair_apart` |
| HMAC-SHA256 output is correct and 32 bytes | `test_generate_hmac_rfc4231_vectors`, `test_generate_hmac_returns_32_bytes` |
| HMAC verification is constant time | `test_verify_hmac_uses_constant_time_compare` |
| AES-GCM output is correct | `test_decrypts_known_aes_256_gcm_vector` |
| Each encryption uses a fresh nonce | `test_message_round_trip_and_fresh_nonce`, `test_fresh_nonce` |
| Modified packets are rejected | `test_tampered_binary_fields`, `test_tampered_metadata`, `test_tampered_hmac_rejected`, `test_tampered_ciphertext_rejected`, tamper demo |
| The AES tag is checked even when the HMAC is valid | `test_aes_tag_checked_even_with_valid_hmac` |
| Every field except `hmac` is authenticated | `test_hmac_exclusion`, `test_unexpected_field`, `test_missing_fields` |
| Wrong keys are rejected | `test_wrong_hmac_key`, `test_wrong_aes_key`, `test_rejects_incorrect_keys` |
| Replayed, old, reordered and reflected packets are rejected | `test_replay_rejected`, `test_out_of_order_packet_rejected`, `test_reflected_packet_rejected`, `test_replayed_packet_rejected` |
| Counters change only after verification | `test_validation_does_not_update_counter`, `test_invalid_hmac_does_not_consume_counter` |
| Each direction has its own keys and counter | `test_directional_keys`, `test_independent_direction_counters`, `test_independent_connections` |
| No plaintext on the wire | `test_wire_packet_contains_no_plaintext`, `test_response_is_encrypted_on_wire`, `test_credentials_encrypted`, `test_wire_frames` |
| Plaintext clients and packets are refused | `test_plaintext_packet_rejected`, `test_plaintext_client_rejected`, `test_plaintext_packet_after_handshake` |
| The server's key is checked against a trusted fingerprint | `test_wrong_fingerprint`, `test_missing_fingerprint`, `test_wrong_fingerprint_rejected`, `test_untrusted_and_plaintext` |
| A replayed or modified handshake fails | `test_replayed_key_exchange`, `test_modified_server_confirmation`, `test_modified_client_confirmation` |
| Every session gets fresh, independent keys | `test_independent_session_keys`, `test_fresh_sessions` |
| RSA-OAEP and PSS reject wrong keys, bad ciphertext and modified messages | `test_oaep_rejects_wrong_private_key`, `test_oaep_rejects_invalid_ciphertext`, `test_pss_rejects_modified_message_signature_and_wrong_key` |
| Hybrid encryption wraps a fresh AES key with RSA-OAEP | `test_hybrid_round_trip_with_fresh_aes_keys`, `test_hybrid_rejects_tampered_fields` |
| AES and HMAC keys are separate, random and 32 bytes | `test_session_keys_are_independent_and_32_bytes`, `test_duplicate_keys_rejected` |
| Stored keys are encrypted, and tampered records are refused | `test_stored_file_does_not_contain_the_key`, `test_tampered_file_is_rejected`, `test_metadata_tampering_rejected`, `test_private_key_is_encrypted` |
| Expired keys are rejected | `test_expired_key_is_rejected` |
| Fingerprints are stable and distinct | `test_fingerprint_is_stable_for_one_key`, `test_fingerprints_differ_between_keys` |
| Passwords use salted PBKDF2-SHA256 and are never stored or printed in plain form | `test_password_hash_is_salted_and_not_stored_plainly`, `test_password_is_never_printed` |
| Accounts lock after repeated failures, including over the network | `test_account_locks_after_repeated_failures`, `test_remote_lockout`, `test_simultaneous_failed_logins` |
| Challenges are fresh and single-use; a user's key is bound to that user | `test_challenge_is_single_use`, `test_challenge_expires`, `test_authenticate_challenge_rejects_other_users_key`, `test_rsa_binding_and_expiry` |
| Sessions are created and checked by the server, are isolated, and expire | `test_create_and_validate_session`, `test_session_isolation`, `test_expired_session` |
| Many clients are served independently | `test_concurrent_clients`, `test_concurrent_independent_connections`, `test_two_clients_and_interruption` |

## 5. Coverage

Line coverage of the application code on 16 December 2026 is **92%** (1,993 of 2,157 statements). CI fails if it falls below 80%.

| File | Coverage |
|---|---|
| `modules/hashing_module.py` | 100% |
| `modules/rsa_module.py` | 98% |
| `modules/aes_module.py` | 96% |
| `modules/authentication.py` | 96% |
| `modules/key_management.py` | 94% |
| `network/protocol.py`, `replay_protection.py`, `security_utils.py` | 98–100% |
| `network/handshake.py` | 94% |
| `network/secure_channel.py`, `accounts.py` | 93% |
| `network/client.py` | 91% |
| `network/server.py` | 88% |
| `network/server_identity.py` | 83% (the interactive console is the main gap) |
| `ui/demos.py` | 97% |
| `ui/session.py`, `ui/gui.py` | 90–91% |
| `ui/cli.py` | 88% |

The floor covers `modules/`, `network/` and `ui/`. Tests, scripts and benchmarks are left out so they can't raise the number.

## 6. Performance

There are two sets of measurements. Both are kept, because they answer different questions.

- **`benchmarks/` (Member 4)**: each cryptographic operation on its own: SHA-256, HMAC, RSA, AES, file and hybrid encryption, PEM key parsing and the worker thread. Results, charts and findings are in [benchmarks/README.md](../benchmarks/README.md).
- **[Phase C performance](phase-c/performance.md) (Member 1)**: the real system, reusing Member 4's timing code. It covers handshake time, message round trips over the secure channel, many clients at once, and the threading speedup. Its message timings replace the earlier per-message estimate, which was built from the agreed parts before the secure channel existed.

The benchmarks are not part of CI, because timings depend on the machine. `test_benchmarks.py` only checks that they run.

## 7. What still needs a person

Automated tests can't confirm these. They are tracked in [traceability.csv](phase-c/traceability.csv).

- **Manual acceptance.** The 32 steps in [acceptance.md](phase-c/acceptance.md) each need someone to run the real app and save a screenshot. None are done yet.
- **Responsiveness.** Someone needs to confirm by hand that chat feels instant.
- **Known limitations to state in the report** (both accepted, see [security.md](phase-c/security.md)):
  - Registration reveals whether a username is already taken, as FR-A1 requires. Login errors don't (finding C-06; NFR-S6 was reconciled with FR-A1 on 16 December 2026).
  - Deleting a key removes the file, but can't guarantee the disk is physically erased.

## 8. Rules for tests

- Every pull request that adds code adds tests for it.
- Tests generate their own keys and data at run time. No real keys, passwords or credentials are committed.
- Tests don't print keys or other secret material.
- Files are written only to pytest's temporary folders. Key stores use a temporary directory through `SCS_KEYSTORE_DIR`.
- No test is skipped. CI fails on any skip.

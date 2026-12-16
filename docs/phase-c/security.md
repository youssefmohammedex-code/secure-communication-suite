# C3 · Integrated security review

**Scope.** The verified client, server worker, credential store, UI boundary, protected framing and
temporary-keystore lifecycle in this checkout. Tests used generated material and process-local accounts.
No third-party system, real account, external service or real key was tested. This is a defensive integration
review, not a proof of protocol security. Severity reflects consequences for the classroom service.

## Findings and disposition

| ID | Severity | Evidence and effect | Resolution and regression |
|---|---|---|---|
| C-01 | Medium | receive_exact previously gave every fragment a fresh socket timeout. Incomplete frames could keep one of 20 workers occupied beyond the intended read budget. | network/protocol.py now uses one monotonic deadline across header and body and restores the timeout. test_single_deadline_for_header_and_body verifies this with a simulated clock. Each valid new frame gets a new budget. |
| C-02 | Low | login_user returned immediately for locked accounts while other failed logins performed PBKDF2. This made lockout distinguishable by work performed. | modules/authentication.py performs dummy PBKDF2 when locked. test_locked_password_work checks invocation and salt length for locked and unknown accounts. This does not prove identical timings. |
| C-03 | Low | The keystore parser accepted duplicate JSON field names using the last value. Extreme nesting could escape as RecursionError. No encrypted metadata forgery was demonstrated. | modules/key_management.py rejects duplicate fields and normalizes excessive nesting to corrupt-record errors. test_ambiguous_keystore_rejected and existing metadata tests. |
| C-04 | Low | RSA import processed server public-key data up to the full framing limit before the RSA-2048 check. | network/handshake.py limits the decoded public key to 4 KiB before import. test_key_bound_before_import verifies ordering. |
| C-05 | Low | The worker retained the previous login or registration dictionary while waiting for another packet. | network/server.py releases the packet reference directly after account dispatch. This reduces retention, not guaranteed memory erasure. test_wire_frames verifies the independent network and log confidentiality boundary. |
| C-06 | Low, accepted | Duplicate registration reports name availability, although login errors are uniform. This conflicted with the broad reading of NFR-S6 and the explicit duplicate-registration outcome in FR-A1 and UI tests. | Preserve the documented duplicate result, which users need in order to pick another name. NFR-S6 now covers login only and names this as an accepted limitation (16 December 2026). A privacy-oriented deployment needs a different registration and recovery contract. |
| C-07 | Medium, residual | Account creation consumes unbounded process memory. PBKDF2 is serialized under the shared lock. A valid idle connection occupies a worker until timeout and deliberate repeated failures can temporarily lock a user. | Keep the service on controlled loopback. Worker cap, input limits, deadlines, lockout and teardown reduce exposure. Quotas, admission control and scalable persistent accounts remain outside this lab design. |

## Controls reviewed

- **Trust boundary.** network/server_identity.py loads the existing encrypted key, checks the private component
  and bit length, and derives the public key. The client pins canonical DER SHA-256 before wrapping keys.
  Missing, mismatched and substituted identities are rejected. No automatic trust or plaintext mode.
  test_identity_console_and_failed_start confirms failed startup does not replace the test record.
- **Handshake.** RSA-2048 OAEP with SHA-256 wraps a 32-byte fresh challenge and four independent 32-byte keys.
  The client and server authenticate the canonical transcript using separate role confirmations. The encrypted
  welcome completes transport setup. test_handshake covers replayed exchanges, duplicate keys, altered
  confirmations, version checks and key validation. Static key transport has no forward secrecy. Compromise
  of the persistent private key can expose recorded sessions. A trusted independent pin channel is essential.
- **Payloads.** AES-256-GCM uses random 12-byte nonces and 16-byte tags. Independent directional HMAC-SHA256
  authenticates metadata and ciphertext. SecureChannel checks exact fields, transport ID and strictly increasing
  integer counters, verifies HMAC and GCM, then advances receive state. test_secure_channel includes invalid
  tags under a valid MAC, reflected traffic, repeated counters and tampered metadata. No nonce uniqueness proof
  or automatic rekeying is claimed.
- **Framing.** Four-byte length prefix, 1 MiB maximum frame, 64 KiB application JSON and 16 KiB chat text.
  Duplicate keys and invalid structures fail. Serialized size can limit heavily escaped messages earlier.
  Server tests cover plaintext, oversized, malformed and interrupted exchanges. Disconnect cleans up in finally.
- **Authentication.** Per-account 16-byte salts, PBKDF2-HMAC-SHA256 with 200,000 rounds, compare_digest,
  five failures and a five-minute lock. One connection and username per challenge, RSA-PSS against the
  enrolled public key, 60-second single-use attempts. The signing key stays in memory. Enrollment requires an
  authenticated session. One-hour random server-only tokens authorize chat independently of client flags.
  A five-minute socket timeout may end an idle session first. test_phase_b and test_secure_client cover
  expiry, forged token fields, concurrent workers, simultaneous failures, duplicate registration and reconnect.
- **At rest.** PBKDF2-protected AES-GCM key records include an authenticated copy of metadata and atomic
  replacement. load_key authenticates before returning the key. is_key_expired is an advisory metadata
  check. Do not use it as proof of authenticity. Rotation and deletion are logical, with no disk
  sanitization or rollback-resistant version history. test_key_management covers altered dates, wrong
  passwords, renamed files and expiry. AES file recovery uses temporary output until verification.
- **UI and resources.** CLI uses getpass in an interactive terminal. GUI masks fields, clears submitted
  passwords and serializes worker access. No local login fallback. Use an interactive console with echo
  suppression available. Tk callbacks run on the UI thread. test_real_window_and_worker_shutdown exercises
  reconnect during close. Session loss appears on the next operation. The echo server intentionally sees
  clear application data after decryption. It does not provide client-to-client end-to-end privacy.
- **Evidence limits.** See [wire checks](traffic.md), [acceptance](acceptance.md) and [results](README.md).
  No claim of TLS equivalence, external deployment readiness, complete timing resistance, exhaustive fuzzing,
  independent assurance or protection of a compromised endpoint.

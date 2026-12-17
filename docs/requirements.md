# Software Requirements Specification (SRS)

Secure Communication Suite — CSE461 Cryptography and Security, Ain Shams University, Fall 2026.

Author: Member 6 (Authentication and UI). Status: final (December 2026); every requirement is traced in [phase-c/traceability.csv](phase-c/traceability.csv). Originally drafted in Phase 1, based on `docs/interfaces.md` (frozen 7 Dec), `docs/architecture.md` and `docs/network_protocol.md`.

## 1. Introduction

### 1.1 Purpose

This document states what the Secure Communication Suite must do and how each requirement maps to a module and a test. It is the reference for design, implementation, testing and the final report.

### 1.2 Scope

The Python suite opens a Tkinter GUI by default. Use `python main.py --cli` for the alternative terminal interface. A client and a server talk over TCP. The application protects data in transit (AES-256-GCM, HMAC-SHA256, replay protection) and at rest (encrypted files and keystore), and authenticates users with a password or an enrolled RSA challenge-response.

It is an educational system inspired by TLS. It is not a replacement for audited production protocols.

### 1.3 Definitions

| Term | Meaning |
|---|---|
| AES-256-GCM | Authenticated symmetric encryption, 32-byte key, 12-byte nonce, 16-byte tag |
| RSA-2048 | Public-key system. OAEP with SHA-256 for encryption, PSS with SHA-256 for signatures |
| HMAC-SHA256 | Keyed message authentication code, 32-byte output |
| PBKDF2 | Password-based key derivation, used here with HMAC-SHA256 and a per-user random salt |
| Challenge-response | The server sends a fresh random nonce, the client signs it with its RSA private key, the server verifies the signature |
| Session token | Random 256-bit value retained on the server for one connection |
| CLI | Command-line interface (`ui/cli.py`) |

### 1.4 Technology decisions (agreed at kickoff)

Python, PyCryptodome, AES-256-GCM, RSA-2048 OAEP/PSS with SHA-256, SHA-256 and HMAC-SHA256, PBKDF2 for passwords, TCP sockets, Tkinter, a CLI and pytest.

### 1.5 References

- `docs/interfaces.md` — agreed function names, parameters and return types
- `docs/architecture.md` — system components and handshake
- `docs/network_protocol.md` — packet format and security rules
- `docs/test_plan.md` — test strategy
- `docs/team-plan.pdf` — roles, timeline and task checklists

## 2. Overall Description

### 2.1 Product perspective

| Component | Module / file | Owner |
|---|---|---|
| Network client/server, handshake, secure channel | `network/*` | Member 1 |
| Block cipher | `modules/aes_module.py` | Member 2 |
| Public-key cryptosystem | `modules/rsa_module.py` | Member 3 |
| Hashing and HMAC | `modules/hashing_module.py` | Member 4 |
| Key management | `modules/key_management.py` | Member 5 |
| Authentication | `modules/authentication.py` | Member 6 |
| GUI, CLI, shared controller and demos | `ui/gui.py`, `ui/cli.py`, `ui/session.py`, `ui/demos.py` | Member 6 |

Both clients use the shared controller for network operations. Authentication is performed by the server after the protected channel is established. The UI talks to the network only through the `SecureClient` interface.

### 2.2 User classes

| Class | Description |
|---|---|
| Chat user | Registers, logs in and exchanges secure messages |
| Demo presenter | Uses the CLI to show each cryptographic module to the instructor |
| Developer / reviewer | Runs the tests and reads the documentation |
| Attacker (modelled) | Guesses passwords, replays or forges packets and challenge responses, tampers with data |

### 2.3 Operating environment

The verified environment was Windows with CPython 3.11.9, PyCryptodome and Tcl/Tk. The default server listens on 127.0.0.1 port 5000.

### 2.4 Constraints and assumptions

- Module function signatures are frozen and may only change with the team lead's agreement.
- Cryptographic primitives come from PyCryptodome; none are written from scratch.
- Binary data is sent as Base64 inside JSON, framed with a 4-byte length prefix. Maximum packet size is 1 MB.
- Network operations require an encrypted channel and an independently trusted fingerprint.
- The server is trusted to hold the user database and the session secret.
- A client knows a trusted fingerprint of the server's public key before the key exchange (`docs/architecture.md` section 4).
- Unauthenticated users may only connect and attempt registration or login; authenticated users may exchange application messages. The server operator starts the server and never reads user secrets, which are never logged.
- No private keys, passwords or generated credentials are committed to GitHub.

## 3. Functional Requirements

Priority: **M** = must, **S** = should. "Module" is the file that implements the requirement.

### 3.1 Registration and password storage (Member 6)

| ID | Requirement | Module | Pri |
|---|---|---|---|
| FR-A1 | `register_user(username, password)` creates an account and returns `True`; it returns `False` if the username already exists | authentication | M |
| FR-A2 | Usernames and passwords must be non-empty strings; any other value is rejected with `TypeError` or `ValueError` | authentication | M |
| FR-A3 | Passwords are stored only as salted PBKDF2-HMAC-SHA256 hashes. The plaintext password is never stored or logged | authentication | M |
| FR-A4 | Every account gets its own random salt, so equal passwords produce different stored hashes | authentication | M |
| FR-A5 | The PBKDF2 iteration count (200,000) and salt size (16 bytes) are named constants in one place, so they can be raised later | authentication | S |

### 3.2 Login and lockout (Member 6)

| ID | Requirement | Module | Pri |
|---|---|---|---|
| FR-A6 | `login_user(username, password)` returns `True` only for a registered user with the correct password | authentication | M |
| FR-A7 | Password comparison is constant time | authentication | M |
| FR-A8 | Failed logins are counted per account. After a set number of consecutive failures (default 5) the account is locked for a set time (default 5 minutes) | authentication | M |
| FR-A9 | A locked account is refused even with the correct password until the lock expires | authentication | M |
| FR-A10 | A successful login resets the failure counter | authentication | M |
| FR-A11 | Failure results do not reveal whether the username exists: an unknown user and a wrong password both return `False`, and an unknown user costs the same PBKDF2 work as a known one | authentication | M |

### 3.3 RSA challenge-response (Member 6, depends on Member 3)

| ID | Requirement | Module | Pri |
|---|---|---|---|
| FR-A12 | `generate_challenge()` returns fresh random bytes (at least 32) from a secure random source | authentication | M |
| FR-A13 | A challenge is single-use: after one verification attempt it cannot be accepted again | authentication | M |
| FR-A14 | Challenges expire after a short time (default 60 seconds) | authentication | S |
| FR-A15 | `verify_challenge(challenge, signature, public_key)` returns `True` only if the challenge was issued by the server, is unused and unexpired, and the RSA-PSS signature verifies. It returns `False` otherwise and never raises on bad input | authentication | M |
| FR-A16 | The public key used for verification must belong to the registered user being authenticated; another user's key is rejected. Implemented by the additive helpers `set_user_public_key(username, public_key)` (binds a validated RSA public key to a registered user) and `authenticate_challenge(username, challenge, signature)` (verifies against the bound key) | authentication | M |
| FR-A17 | A modified challenge, a forged or truncated signature, or a wrong key is rejected | authentication | M |

### 3.4 Sessions (Member 6)

| ID | Requirement | Module | Pri |
|---|---|---|---|
| FR-A18 | `create_session(username)` is called by the server after successful authentication; it refuses an unknown user | authentication | M |
| FR-A19 | A token is a 256-bit random value (`secrets.token_hex(32)`) recorded server-side with its username and an expiry (default 1 hour). Because the token is unguessable and checked against server state, no client can forge or alter one | authentication | M |
| FR-A20 | `validate_session(token)` returns `True` only for a known, unexpired token; malformed, made-up or expired tokens return `False` | authentication | M |
| FR-A21 | The server rejects application messages from connections that have no valid session | authentication, network | M |
| FR-A22 | A session can be ended (logout) and is then invalid | authentication | S |

### 3.5 Command-line interface (Member 6)

| ID | Requirement | Module | Pri |
|---|---|---|---|
| FR-U1 | The CLI offers a menu to register, log in (password and RSA challenge-response) and log out | ui | M |
| FR-U2 | The CLI connects to the server and sends and receives chat messages through `SecureClient` only | ui | M |
| FR-U3 | The CLI demonstrates AES encryption and decryption of text and files | ui | M |
| FR-U4 | The CLI demonstrates RSA key generation, encryption, signing and verification | ui | M |
| FR-U5 | The CLI demonstrates SHA-256, HMAC and the tamper-detection check | ui | M |
| FR-U6 | The CLI demonstrates key management: store, load, fingerprint, rotate and expiry | ui | M |
| FR-U7 | Passwords are entered without echo (`getpass`) and never printed | ui | M |
| FR-U8 | Errors are shown as clear messages, not stack traces; a feature whose module is unavailable reports that instead of crashing | ui | M |
| FR-U9 | Retired with plaintext mode. The CLI requires a verified connection for network functions | ui | S |
| FR-U10 | A graphical window (`ui/gui.py`, started by `python main.py`) offers the same functions as the CLI in three tabs: Account (register, password login, RSA key enrollment and challenge-response login), Chat and Crypto Demos. The text menu remains available with `--cli` and is used automatically if tkinter is missing | ui | S |
| FR-U11 | The window never freezes: slow work (RSA key generation, demos, network calls) runs on a background thread. Password fields are masked and cleared after use, and private keys are never shown or saved | ui | S |

### 3.6 Other modules (for traceability)

| ID | Requirement | Module | Owner |
|---|---|---|---|
| FR-C1 | AES-256-GCM encrypt/decrypt with a fresh 12-byte nonce; wrong key or modified data raises `ValueError` | aes_module | 2 |
| FR-C2 | File encryption and decryption for data at rest; threaded `EncryptionWorker` | aes_module | 2 |
| FR-C3 | RSA-2048 key generation (PEM), OAEP encrypt/decrypt, PSS sign/verify; an invalid signature returns `False` | rsa_module | 3 |
| FR-C4 | Hybrid encryption: RSA wraps a random AES key | rsa_module | 3 |
| FR-C5 | SHA-256 of data and files; HMAC-SHA256 generate and constant-time verify | hashing_module | 4 |
| FR-C6 | Tamper-detection demo | scripts/tamper_demo | 4 |
| FR-K1 | Independent 32-byte AES and HMAC session keys | key_management | 5 |
| FR-K2 | Password-protected keystore (PBKDF2 + AES); keys are never stored in plain form | key_management | 5 |
| FR-K3 | SHA-256 public key fingerprints and verification | key_management | 5 |
| FR-K4 | Key rotation and expiry; expired keys are rejected | key_management | 5 |
| FR-N1 | TCP client/server with length-prefixed JSON packets | network | 1 |
| FR-N2 | Handshake: verify the server key fingerprint, send RSA-wrapped session keys | network | 1 |
| FR-N3 | Every message is AES-GCM encrypted and carries an HMAC; directions use separate keys and counters | network | 1 |
| FR-N4 | Duplicate, old and out-of-order counters are rejected | network | 1 |

## 4. Non-Functional Requirements

### 4.1 Security

| ID | Requirement |
|---|---|
| NFR-S1 | Passwords use PBKDF2-HMAC-SHA256 with a random salt of at least 16 bytes and at least 200,000 iterations |
| NFR-S2 | Secrets (passwords, private keys, session secrets, tokens) are never written to logs, console output or Git |
| NFR-S3 | Random values (salts, challenges, keys, nonces) come from a cryptographically secure source |
| NFR-S4 | Secret and MAC comparisons are constant time |
| NFR-S5 | Invalid cryptographic input is rejected, not silently accepted |
| NFR-S6 | Login does not reveal whether a username exists, and login failure messages are uniform. Registration does report a taken username, as FR-A1 requires; this is an accepted limitation (security review finding C-06) |
| NFR-S7 | Login must be performed only over the protected channel |
| NFR-S8 | Brute-force guessing is limited by account lockout |

### 4.2 Reliability and usability

| ID | Requirement |
|---|---|
| NFR-R1 | A malformed packet or failed authentication does not crash the server |
| NFR-U1 | A user can finish register, login and one chat exchange from the CLI menu without reading the source |
| NFR-U2 | Prompts and error messages are short and clear |

### 4.3 Performance

| ID | Requirement |
|---|---|
| NFR-P1 | One password hash or check takes well under 1 second on an ordinary laptop |
| NFR-P2 | Chat latency on localhost is not noticeable to the user |
| NFR-P3 | Per-message cost is dominated by AES and HMAC, not RSA; RSA is used only during the handshake (`benchmarks/README.md`) |

### 4.4 Maintainability and quality

| ID | Requirement |
|---|---|
| NFR-M1 | Every module has unit tests in `tests/test_<module>.py`; target at least 80% line coverage of `modules/` |
| NFR-M2 | Tests create their own keys and data at run time and write only to temporary folders |
| NFR-M3 | CI (`ruff` and `pytest`) must pass before a pull request is merged |
| NFR-M4 | Work follows the branch-per-module and pull-request workflow; nothing is pushed directly to `main` |

## 5. User Stories and Module Mapping

| Story | As a... | I want to... | So that... | Requirements | Module(s) | Tests |
|---|---|---|---|---|---|---|
| US-1 | New user | register with a username and password | I can have an account | FR-A1–A5 | authentication, ui | `test_authentication.py` (register, duplicate, validation, salted hash) |
| US-2 | Registered user | log in with my password | the server knows it is me | FR-A6, A7, A10, A11 | authentication, ui | `test_authentication.py` (login ok, wrong password, unknown user) |
| US-3 | Account owner | have my account locked after repeated failures | guessers cannot brute-force it | FR-A8, A9 | authentication | `test_authentication.py` (lockout, lock expiry) |
| US-4 | Registered user | prove my identity with my RSA private key | login is strong without sending my key | FR-A12–A17 | authentication, rsa_module | `test_authentication.py` (valid, reused, modified, forged, other user's key) |
| US-5 | Logged-in user | keep a session after login | I do not re-enter credentials for every message | FR-A18–A22 | authentication | `test_authentication.py` (valid, expired, unknown token, logout) |
| US-6 | Chat user | send and receive messages that others cannot read or change | my conversation stays private and intact | FR-N1–N4, FR-C1, FR-C5 | network, aes_module, hashing_module | `test_phase_b.py`, `test_secure_client.py`, `test_secure_server.py` |
| US-7 | Chat user | be sure I am talking to the real server | nobody impersonates it | FR-N2, FR-K3 | network, key_management | `test_handshake.py`, `test_phase_b.py`, `test_secure_client.py`, `test_key_management.py` |
| US-8 | Chat user | have replayed or tampered packets rejected | an attacker cannot reuse or alter traffic | FR-N3, N4, FR-C6 | network, hashing_module | `test_replay_protection.py`, `test_tamper_demo.py`, `test_secure_channel.py`, `test_secure_server.py`, `test_phase_b.py` |
| US-9 | User | encrypt and decrypt my files | stored data is protected at rest | FR-C2 | aes_module | `test_aes.py` |
| US-10 | User | keep my keys in a password-protected store with rotation and expiry | stolen files do not expose keys | FR-K1–K4 | key_management | `test_key_management.py` |
| US-11 | Instructor | see every module work from one program | I can grade completeness | FR-U1–U9 | ui | Manual demo script; CLI smoke tests |
| US-12 | Developer | run automated tests and see the results | I can trust each change | NFR-M1–M4 | all | `pytest`, CI |

## 6. Traceability: requirement areas to team-plan checklist (Member 6)

| Team-plan task | Requirement IDs |
|---|---|
| Write the SRS and map each user story to a module | Sections 3 and 5 of this document |
| Registration and login with salted PBKDF2 hashes and lockout | FR-A1–A11 |
| RSA challenge-response login | FR-A12–A17 |
| Session tokens or HMAC-signed session state | FR-A18–A22 |
| CLI that drives every demo | FR-U1–U9 |
| Unit tests: wrong password, locked account, forged challenge response | US-2, US-3, US-4 |

## 7. Integration decisions

1. **Binding a public key to a user (implemented).** The frozen `register_user(username, password)` has no public-key parameter, yet `docs/interfaces.md` requires keys to be associated with the registered user. The implementation adds two helpers, `set_user_public_key` and `authenticate_challenge`, which do not change any frozen signature.
2. **Where the server keeps user data (decided).** All authentication state (accounts, challenges, sessions) lives in process memory and is lost when the server restarts. Nothing is written to disk, so no password, salt or token can be committed. A persistent store is out of scope.
3. **Account packets.** See [the protocol](network_protocol.md). The server retains FR-A19 tokens and checks each protected operation. No token is returned to the UI.
4. **Defaults (decided, adjustable).** 5 failed attempts, 5-minute lock, 60-second challenge lifetime, 1-hour session, 200,000 PBKDF2 iterations.
5. **Key management.** The standalone demo uses a temporary encrypted keystore including rotation and expiry checks.

## 8. Security Scope and Limitations

The suite is educational and inspired by TLS. It is not a complete TLS implementation and does not replace audited production protocols (`docs/architecture.md` section 8). With static RSA key transport, later disclosure of the server's private key could expose the session keys of recorded handshakes, unlike an ephemeral key-agreement design (`docs/member-3-rsa.md`). Authentication state is held in memory only and is lost when the server restarts, and challenge-response private keys are held in the client's memory only. These limits are accepted for the course project.

## 9. Verification

Each functional and security requirement is checked by the tests catalogued in `docs/test_plan.md` section 4, which maps requirements to tests. Requirements marked there as "planned" are verified once the owning module is merged. Section 5 above maps each user story to its tests. CI runs the lint and the full test suite and must pass before any change reaches `main`.

## 10. Implementation Status

Server-side authentication and authorization are complete. `network/accounts.py` binds login state to a connection. `network/server.py` checks that state before each echo. Both interfaces passed manual verification. See the [final verification summary](../README.md).

| Area | Requirements | Status |
|---|---|---|
| Registration, login, lockout, challenge-response, sessions | FR-A1 to FR-A20, FR-A22 | Done and tested (`tests/test_authentication.py`) |
| Server rejects unauthenticated messages | FR-A21, NFR-S7 | Implemented in server.py and accounts.py. See test_phase_b.py |
| CLI: register, login, chat | FR-U1 (password), FR-U2, FR-U7 | Done |
| CLI: challenge-response login, AES, RSA, hashing and tamper demos | FR-U1, FR-U3 to FR-U5 | Done in this branch |
| CLI: key management demo | FR-U6 | Implemented using a temporary store |
| CLI errors and transport status | FR-U8, FR-U9 | Plaintext mode retired. Only standalone demos work offline |
| Graphical interface | FR-U10, FR-U11 | Verified manually and covered by `tests/test_gui.py` |

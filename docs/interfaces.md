# Secure Communication Suite — Module Interfaces

## 1. General Rules

- Language: Python
- Cryptographic library: PyCryptodome
- All cryptographic operations use bytes unless otherwise specified.
- Text messages are encoded using UTF-8.
- Binary network data is serialized using Base64.
- Network packets use JSON and length-prefixed TCP framing.
- Function signatures must not change without agreement from the team lead.
- Modules must not print sensitive information.
- Invalid cryptographic data must be rejected.

## 2. Member 2 — AES Module

File: modules/aes_module.py

Algorithm: AES-256-GCM

Parameters:
- Key: 32 bytes
- Nonce: 12 bytes, newly generated for every encryption
- Authentication tag: 16 bytes

Functions:

    encrypt(plaintext: bytes, key: bytes) -> dict
    decrypt(encrypted_data: dict, key: bytes) -> bytes
    encrypt_file(input_path, output_path, key)
    decrypt_file(input_path, output_path, key)

Encryption returns a dictionary containing:
- nonce: bytes
- ciphertext: bytes
- tag: bytes

Decryption must verify the authentication tag and raise ValueError when authentication fails.

The module also provides the threaded EncryptionWorker.

## 3. Member 3 — RSA Module

File: modules/rsa_module.py

Algorithm: RSA-2048

- Encryption: OAEP with SHA-256
- Signatures: PSS with SHA-256
- Key format: PEM bytes

Functions:

    generate_key_pair() -> tuple[bytes, bytes]
    encrypt(data: bytes, public_key: bytes) -> bytes
    decrypt(data: bytes, private_key: bytes) -> bytes
    sign(data: bytes, private_key: bytes) -> bytes
    verify(data: bytes, signature: bytes, public_key: bytes) -> bool

Key generation returns (private_key, public_key).

Invalid signatures return False. Invalid ciphertext is rejected.

The module also provides a hybrid encryption helper.

## 4. Member 4 — Hashing Module

File: modules/hashing_module.py

Functions:

    sha256(data: bytes) -> str
    hash_file(file_path: str) -> str
    generate_hmac(data: bytes, key: bytes) -> bytes
    verify_hmac(data: bytes, key: bytes, received_hmac: bytes) -> bool

SHA-256 returns a hexadecimal string.

HMAC-SHA256 returns a 32-byte digest.

HMAC verification uses constant-time comparison.

## 5. Member 5 — Key Management

File: modules/key_management.py

Functions:

    generate_session_key() -> bytes
    generate_session_keys() -> tuple[bytes, bytes]
    save_key(name, key, password)
    load_key(name, password) -> bytes
    get_fingerprint(public_key: bytes) -> str
    verify_fingerprint(public_key: bytes, expected: str) -> bool
    rotate_key(name, password)
    is_key_expired(name) -> bool

generate_session_keys returns (aes_key, hmac_key).

Each key is independently generated and 32 bytes long.

Public key fingerprints use SHA-256 over a consistently encoded public key.

Private keys must be stored in encrypted form. Expired keys must be rejected.

## 6. Member 6 — Authentication and UI

Files: modules/authentication.py and ui/cli.py

Functions:

    register_user(username: str, password: str) -> bool
    login_user(username: str, password: str) -> bool
    generate_challenge() -> bytes
    verify_challenge(challenge: bytes, signature: bytes, public_key: bytes) -> bool
    create_session(username: str) -> str
    validate_session(token: str) -> bool

Password storage uses salted PBKDF2-SHA256.

Authentication includes account lockout and RSA challenge-response.

Challenges must be fresh and single-use. Public keys used for user authentication must be associated with the registered user.

The server controls session creation and validation.

## 7. Member 1 — Network Security

Files:
- network/server.py
- network/client.py
- network/protocol.py
- network/handshake.py
- network/secure_channel.py

Client interface:

    class SecureClient:
        connect(host, port)
        authenticate(username, password)
        send_message(message)
        receive_message()
        disconnect()

Network communication uses TCP sockets.

The secure channel uses RSA-protected session key establishment, AES-GCM encryption, HMAC-SHA256 packet authentication and replay prevention.

AES and HMAC keys are separate. Communication directions maintain independent keys and counters.

Public keys must be authenticated against trusted fingerprints or another agreed trust mechanism before key exchange.

The UI uses the SecureClient interface.

## 8. Integration Rules

- Each member owns their assigned module.
- Each member works on their assigned Git branch.
- Every module includes unit tests.
- Pull requests require review before merging.
- Integration changes must be coordinated with Member 1.
- No private keys, passwords or generated credentials are committed to GitHub.

## 9. Deadlines

- December 7: Interface agreement and design
- December 10: AES, RSA and hashing modules
- December 13: Key management and authentication
- December 16: Integration and testing
- December 17: Final report and presentation
- December 18: Submission
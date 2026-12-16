# Network Protocol Specification

## Transport

- Protocol: TCP
- Development host: 127.0.0.1
- Development port: 5000
- Maximum JSON frame body: 1 MiB (1,048,576 bytes)

## Packet Framing

Each packet contains a four-byte unsigned integer in network byte order representing the JSON payload length, followed by the encoded JSON payload.

## Serialization

JSON is used for structured network messages.

UTF-8 is used for text encoding. Base64 is used to represent binary cryptographic values.

Deterministic JSON serialization is used when calculating message authentication codes.

## Outer packet types

The four handshake packets contain `type` and `version` (1) plus the fields below. After confirmation, all application packets travel inside `secure_message` records.

| Type | Direction | Fields and purpose |
|---|---|---|
| server_hello | Server → client | public_key and fresh 32-byte challenge. The client verifies the trusted fingerprint. |
| client_key_exchange | Client → server | encrypted_keys contains the RSA-OAEP encryption of the challenge and four directional traffic keys. |
| server_finished | Server → client | hmac confirms the server role and handshake transcript. |
| client_finished | Client → server | hmac confirms the client role and handshake transcript. |
| secure_message | Both | Protected application record with the exact fields below. |

## Secure Packet Fields

| Field | Description |
|---|---|
| type | Outer packet type |
| session_id | Unique secure session identifier |
| counter | Sequential message counter |
| nonce | Base64-encoded AES-GCM nonce |
| ciphertext | Base64-encoded encrypted payload |
| tag | Base64-encoded AES-GCM authentication tag |
| hmac | Base64-encoded HMAC-SHA256 value |

## Security Rules

1. Session keys must never be transmitted in plaintext.
2. Private keys must never be transmitted.
3. Public keys must be verified using trusted identity information.
4. Each encryption operation must use a fresh nonce.
5. AES and HMAC keys must be separate.
6. Communication directions must use independent keys and counters.
7. All secure packet fields except the HMAC itself must be authenticated.
8. Invalid HMAC values and authentication tags must cause packet rejection.
9. Duplicate, outdated and unexpected message counters must be rejected.
10. Check the session ID and expected counter before verifying the HMAC. Verify the GCM tag and decode UTF-8 before committing the receive counter. Each direction starts at zero and sends counter 1 first.
11. Application services must reject unauthenticated users.
12. Sensitive credentials and keys must not appear in logs.

## Encrypted application packets

Every server reply has exactly `type` and `message`. The server sends `welcome` after successful key confirmation. The connection starts as a guest. Registration does not grant access.

| Server type | Meaning of message |
|---|---|
| welcome | Secure connection established |
| register_result | Account creation returned ok or denied |
| login_result | Password login returned ok or denied |
| enroll_key_result | Public key enrollment returned ok or denied |
| challenge | Base64-encoded 32-byte account challenge |
| challenge_response_result | RSA login returned ok or denied |
| logout_result | ok, including when already signed out |
| response | Echo text prefixed with `Server received: ` |
| error | Explanation of a malformed, unknown or unauthorized request |
| goodbye | Secure connection closed after a valid disconnect request |

Client requests contain exactly `type` plus the fields listed below. Invalid framing, duplicate JSON keys and channel failures close the connection. Application JSON is limited to 64 KiB. Chat text is limited to 16 KiB UTF-8 before serialization.

| Request | Extra fields | State and effect |
|---|---|---|
| register | username, password | Guest creates an in-memory account and remains signed out |
| login | username, password | Guest can start a server-held session |
| enroll_key | public_key | Signed-in user's own RSA-2048 public key, Base64, at most 1024 encoded bytes |
| challenge_request | username | Guest receives a fresh 32-byte challenge for this connection and user |
| challenge_response | signature | Guest submits one Base64 RSA-PSS signature of 256 bytes, consuming the pending attempt |
| logout | none | Idempotent. Invalidates the token and any pending challenge |
| message | message | Valid session required. Returns response with an echo or error |
| disconnect | none | Either state. Returns goodbye and closes |

Usernames are printable, nonblank and at most 128 UTF-8 bytes. Passwords are 1 to 1024 UTF-8 bytes.
The account store serializes server operations with a lock. No network I/O happens inside it.
A new challenge replaces the old one. Login, registration, logout, enrollment and disconnect cancel pending challenges.
Authentication tokens are never sent. A session ID in the outer secure packet identifies the transport only.
On expiry the next protected request is denied. Reconnection requires a new handshake and login.

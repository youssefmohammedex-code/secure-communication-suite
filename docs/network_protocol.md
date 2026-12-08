# Network Protocol Specification

## Transport

- Protocol: TCP
- Development host: 127.0.0.1
- Development port: 5000
- Maximum packet size: 1 MB

## Packet Framing

Each packet contains a four-byte unsigned integer in network byte order representing the JSON payload length, followed by the encoded JSON payload.

## Serialization

JSON is used for structured network messages.

UTF-8 is used for text encoding. Base64 is used to represent binary cryptographic values.

Deterministic JSON serialization is used when calculating message authentication codes.

## Development Packet Types

- welcome: initial server response
- message: client message
- response: server response
- error: invalid request notification
- disconnect: connection termination

## Planned Secure Packet Types

- handshake_hello
- handshake_key_exchange
- handshake_confirmation
- secure_message

Authentication requests, authentication responses and application messages will be carried inside protected secure messages.

## Planned Secure Packet Fields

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
10. Counters must only be updated after successful cryptographic verification.
11. Application services must reject unauthenticated users.
12. Sensitive credentials and keys must not appear in logs.

## Implementation Status

TCP communication and packet framing are implemented in the initial prototype.

Replay protection and binary serialization utilities are prepared independently.

The final secure handshake, encrypted communication and authentication will be integrated after the required cryptographic modules are available.
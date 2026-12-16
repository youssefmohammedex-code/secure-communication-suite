# System Architecture

## 1. Architecture Overview

The Secure Communication Suite uses a modular architecture in which individual cryptographic and security modules are integrated through a central networking component.

The system follows a client/server communication model using TCP sockets. The client initiates a connection, while the server manages incoming connections and provides secure communication services.

## 2. System Components

### Internet Services Security

Responsible for TCP communication, packet framing, session establishment, secure message transmission, replay protection and integration of the cryptographic modules.

### Block Cipher Module

Provides AES-256-GCM encryption and decryption for network messages and stored files.

### Public-Key Cryptosystem Module

Provides RSA-2048 key generation, OAEP encryption and decryption, PSS digital signatures and hybrid encryption.

### Hashing Module

Provides SHA-256 hashing, file integrity verification and HMAC-SHA256 message authentication.

### Key Management Module

Provides secure key generation, encrypted key storage, public key fingerprint verification, key distribution, rotation and expiry.

### Authentication Module

Provides user registration, password-based authentication, account lockout, RSA challenge-response authentication and session management.

### User Interface

Tkinter and CLI share ui/session.py and the same verified SecureClient. Offline use is limited to standalone demonstrations.

## 3. Network Protocol

TCP is used as the underlying transport protocol.

Each packet consists of a four-byte length header followed by a JSON payload. Binary cryptographic values are represented using Base64 encoding.

The JSON frame body is limited to 1 MiB (1,048,576 bytes).

## 4. Secure Handshake

The client establishes a TCP connection with the server.

The server provides its RSA public key and a fresh handshake challenge. The client verifies the public key against a previously trusted fingerprint.

Independent AES and HMAC keys are generated for each communication direction. The session key material is encrypted using RSA-OAEP and transmitted to the server.

Both parties verify authenticated handshake confirmation before establishing the secure channel.

## 5. Secure Message Transmission

Outgoing messages are encrypted using AES-256-GCM. Each packet contains a session identifier, message counter, nonce, ciphertext and authentication tag.

An HMAC-SHA256 value is calculated over the authenticated packet fields using a separate HMAC key.

The receiver processes each incoming record in this order.

1. Check the packet structure, exact fields, type and session identifier.
2. Require the next positive integer counter for this direction without advancing receive state.
3. Decode and check the HMAC length, then verify HMAC-SHA256 over the authenticated fields.
4. Decode the nonce, ciphertext and tag, enforce size limits, decrypt and verify the GCM tag, then decode the plaintext as UTF-8.
5. Commit the receive counter. The application then parses JSON and checks request permissions.

A failed channel check leaves the receive counter unchanged. A verified record consumes its counter even if the application later denies the request.

## 6. Replay Protection

Each connection maintains independent sending and receiving counters.

Duplicate, outdated and unexpected counters are rejected. Counters are authenticated as part of the network packet.

## 7. Authentication

User authentication is performed after establishing the protected communication channel.

The encrypted welcome establishes guest access. Registration leaves the user signed out. Password login or a valid RSA challenge response creates a server-held session. The server checks this session before each echo and key enrollment.

## 8. Security Scope and Limitations

The application is an educational secure communication system inspired by established security protocols such as TLS.

It is not a complete TLS implementation and is not intended to replace audited production security protocols.

Static RSA transport does not provide forward secrecy. No plaintext transport is supported.
The encrypted server identity persists across restarts. Accounts, challenges and sessions do not.
ConnectionAccount keeps the token and pending challenge per worker. See [account protocol](network_protocol.md).

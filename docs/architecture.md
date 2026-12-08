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

Provides a command-line interface through which users access the application and its cryptographic services.

## 3. Network Protocol

TCP is used as the underlying transport protocol.

Each packet consists of a four-byte length header followed by a JSON payload. Binary cryptographic values are represented using Base64 encoding.

A maximum packet size of 1 MB is enforced to prevent excessively large incoming packets.

## 4. Planned Secure Handshake

The client establishes a TCP connection with the server.

The server provides its RSA public key and a fresh handshake challenge. The client verifies the public key against a previously trusted fingerprint.

Independent AES and HMAC keys are generated for each communication direction. The session key material is encrypted using RSA-OAEP and transmitted to the server.

Both parties verify authenticated handshake confirmation before establishing the secure channel.

## 5. Planned Secure Message Transmission

Outgoing messages are encrypted using AES-256-GCM. Each packet contains a session identifier, message counter, nonce, ciphertext and authentication tag.

An HMAC-SHA256 value is calculated over the authenticated packet fields using a separate HMAC key.

The receiver verifies the HMAC, validates the session identifier and message counter, and verifies the AES-GCM authentication tag during decryption.

The receiving counter is updated only after successful cryptographic verification.

## 6. Replay Protection

Each connection maintains independent sending and receiving counters.

Duplicate, outdated and unexpected counters are rejected. Counters are authenticated as part of the network packet.

## 7. Authentication

User authentication is performed after establishing the protected communication channel.

The server verifies user credentials and restricts application services to authenticated users.

## 8. Security Scope and Limitations

The application is an educational secure communication system inspired by established security protocols such as TLS.

It is not a complete TLS implementation and is not intended to replace audited production security protocols.

The initial networking prototype operates in plaintext for local development and testing only. Cryptographic protection will be enabled during module integration.
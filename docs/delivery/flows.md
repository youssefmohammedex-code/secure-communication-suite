# Integration guide for the delivery candidate

These editable Mermaid diagrams describe the current release. Earlier meeting notes, member proposals and Phase B counts are historical. Use the [packet contract](../network_protocol.md), [interface agreement](../interfaces.md) and [security findings](../phase-c/security.md) alongside the diagrams.

## Components and trust boundaries

```mermaid
flowchart LR
  Tk[Tk forms] --> W[Background worker]
  W --> C[ui.session.Controller]
  W --> Q[Result queue] --> Tk
  CLI[Terminal] --> C
  C --> SC[SecureClient]
  SC <-->|Framed TCP| S[Server worker per socket]
  S --> A[ConnectionAccount]
  A --> L[Locked authentication store]
  SC --> H[Handshake and SecureChannel]
  S --> H
  H --> M[AES GCM / HMAC / RSA / replay counters]
  H --> K[Key and fingerprint helpers]
  CLI --> D[Local demos]
  Tk --> D
```

The two endpoints each instantiate their own protocol objects. Only the server holds account authority. The worker limit bounds concurrent connections. Password work under the account lock can delay other users. Tk applies queued results on its event thread. Terminal calls are synchronous. Local demos cannot authorize a session.

## Startup and key establishment

```mermaid
sequenceDiagram
 participant O as Operator
 participant K as Encrypted store
 participant S as Server
 participant C as Client
 O->>K: Initialize once on a new installation
 O->>K: Load with password for public fingerprint
 O->>C: Deliver verified fingerprint independently
 S->>K: Unlock existing identity and validate
 alt Unavailable or invalid
 S-->>O: Stop startup
 else Valid identity
 S->>S: Bind and listen
 C->>S: TCP connect
 S->>C: server_hello with RSA public key and fresh challenge
 C->>C: Check version, key and trusted pin or abort
 C->>S: client_key_exchange with OAEP(challenge and four keys)
 S->>S: Decrypt and compare challenge
 S->>C: server_finished transcript MAC
 C->>S: client_finished transcript MAC
 S->>C: Encrypted welcome after confirmation
 end
```

The 32-byte challenge plus four 32-byte keys total 160 bytes. The transcript hash identifies the transport. Each direction has one AES key, one HMAC key and independent counter state. A failed check terminates the handshake.

## Authorization, records and teardown

```mermaid
sequenceDiagram
 participant C as Verified client
 participant S as Server worker
 participant A as Account store
 C->>S: register over encrypted channel
 S->>A: Store salted verifier if unique
 S->>C: Result, still guest
 C->>S: login
 S->>A: Check lockout and password
 A-->>S: On success create server-only token
 opt Enroll then use RSA login
 C->>S: enroll_key for current account
 C->>S: logout then challenge_request
 S->>C: Fresh single-use challenge
 C->>S: challenge_response with PSS signature
 S->>A: Consume challenge and authenticate or deny
 end
 C->>S: Protected message
 alt Counter repeated or invalid record
 S->>S: Reject without advancing receive state and close
 else Verified record
 S->>S: Advance counter and parse request
 S->>A: Validate current worker session
 S-->>C: Protected echo or denial
 end
 C->>S: logout
 S->>A: Invalidate session and cancel challenge
 C->>S: disconnect
 S-->>C: Goodbye
 S->>S: Release socket and worker
```

Framing uses a four-byte big-endian length. Authentication covers canonical envelope fields. Check the expected counter before HMAC and GCM verification and commit it only after verification. A valid packet can still carry a forbidden request. Idle timeout, broken sockets and shutdown also trigger worker cleanup. Five failed password attempts lock for 300 seconds. Challenges last 60 seconds and sessions last one hour. A new connection always starts signed out.

## Evidence and precedence

Use [reproduction](../phase-c/reproduce.md) for command details, [traceability](../phase-c/traceability.csv) for individual requirements, [acceptance](../phase-c/acceptance.md) for human checks and [traffic](../phase-c/traffic.md) for capture scope. The 87-row matrix records the Phase C baseline. Phase D adds draft report, slides and a source archive outside the repository. The owner subsequently completed manual GUI and CLI verification. Optional Wireshark capture was intentionally skipped. See the [current verification summary](../../README.md).

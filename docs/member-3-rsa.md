# Member 3 report and Phase 2 demo

## Literature survey

The Secure Communication Suite combines symmetric encryption, public-key cryptography and message authentication. The selection criteria are security strength, the function each primitive provides and compatibility with the suite’s Python interfaces.

### AES and DES

DES uses a 56-bit effective key. NIST withdrew the DES standard in 2005 because it no longer provided sufficient protection. AES uses a 128-bit block and supports keys of 128, 192 or 256 bits. For this suite, AES-256 in Galois/Counter Mode (GCM) encrypts payloads and produces an authentication tag. The receiver verifies the tag before returning plaintext, and the sender uses a unique nonce for each encryption under a given key. [NIST DES withdrawal](https://csrc.nist.gov/news/2005/withdrawal-of-fips-46-3-fips-74-and-fips-81), [FIPS 197](https://csrc.nist.gov/pubs/fips/197/final), [NIST SP 800-38D](https://csrc.nist.gov/pubs/sp/800/38/d/final).

### RSA and elliptic-curve cryptography

NIST estimates about 112 bits of classical security for RSA with a 2,048-bit modulus and for elliptic-curve groups with a 224–255-bit subgroup order. At the 128-bit security level, its comparison lists RSA-3072 and elliptic-curve groups with a 256–383-bit subgroup order. The shorter curve parameters can reduce key and message sizes. ECC key agreement with ECDHE would require both peers to agree on a shared secret and derive traffic keys from it. The suite uses RSA to demonstrate key transport directly with OAEP and signature verification with PSS. At the estimated classical security levels, the protection of an AES-256 key transported under RSA-2048 depends on the RSA key as well. [NIST SP 800-57 Part 1 Rev. 5, `5.6.1](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-57pt1r5.pdf#page=67), [RFC 8017, ``7–8](https://www.rfc-editor.org/rfc/rfc8017), [RFC 8446, `4.2.8](https://www.rfc-editor.org/rfc/rfc8446#section-4.2.8).

### SHA-256 and MD5

SHA-256 produces a 256-bit digest. A digest can detect file changes when the expected value comes from a trusted source. MD5 produces a 128-bit digest and has practical collision attacks, so RFC 6151 rules it out for uses requiring collision resistance, including digital signatures. On the network, a party that can change a message can also recompute an unkeyed digest. HMAC-SHA256 uses a separate shared key so the receiver can authenticate the message and detect changes. [FIPS 180-4](https://doi.org/10.6028/NIST.FIPS.180-4), [RFC 6151](https://www.rfc-editor.org/rfc/rfc6151), [RFC 2104](https://www.rfc-editor.org/rfc/rfc2104).

### TLS as a design model

TLS 1.3 separates the handshake, which establishes keys and authenticates peers as required, from the record layer, which protects application data with authenticated encryption. The suite follows that separation and verifies the server’s public key against a trusted fingerprint before sending session key material (`network/handshake.py`). TLS 1.3 removed static RSA key transport and can use ephemeral Diffie–Hellman for forward secrecy. With the suite’s static RSA transport, later disclosure of the server’s private key could expose session keys from recorded handshakes. RSA-PSS signatures may still be used for authentication in TLS 1.3. [RFC 8446, ``1.2, 4.4 and 5](https://www.rfc-editor.org/rfc/rfc8446).

## RSA methodology

The RSA module uses PyCryptodome and returns a tuple containing the private and public keys as PEM bytes, in that order. Callers use the public key for encryption and verification and the private key for decryption and signing. The calling layer is responsible for trusting the correct public key and protecting stored private keys.

- **RSA-OAEP with SHA-256** protects short values such as session key material. The maximum input is 190 bytes for RSA-2048 (256 − 2 × 32 − 2). OAEP ciphertext is 256 bytes. [RFC 8017, `7.1](https://www.rfc-editor.org/rfc/rfc8017#section-7.1).
- **RSA-PSS with SHA-256** signs a hash of the message or challenge and uses a 32-byte salt. Verification returns false if the signature, data or key fails verification. A challenge-response caller must also check freshness and bind the public key to the claimed identity. [RFC 8017, `8.1](https://www.rfc-editor.org/rfc/rfc8017#section-8.1).
- **Hybrid encryption** generates a fresh 32-byte AES key for each payload and encrypts that key with RSA-OAEP. The helper passes the payload and AES key to Member 2’s AES-GCM module and returns four byte fields, `wrapped_key`, `nonce`, `ciphertext` and `tag`. Decryption unwraps the AES key, checks its length and delegates authenticated decryption to the AES module. Any party with the recipient’s public key can construct a valid hybrid packet. Authenticating the sender requires a verified signature or an authenticated session.

## Test results

All 18 RSA tests pass against Member 2’s AES-GCM module, which is now merged, so none are skipped. They cover PEM export, OAEP round trips and input limits, wrong keys, invalid ciphertext, PSS verification, and hybrid encryption with its tamper checks. Line coverage of `modules/rsa_module.py` is 98%. The full suite of 442 tests passes (see `docs/test_plan.md`).

In the integrated system, the handshake uses RSA-OAEP to send session key material to the server after checking its fingerprint, and the optional account login uses RSA-PSS challenge-response. Benchmarks are in `benchmarks/README.md`: OAEP encryption and PSS verification take about 0.3 ms, while decryption and signing take about 14 ms, most of it parsing the private key from PEM.

Earlier milestone: the first run recorded 89 passes and five skips, because the five hybrid tests waited for the AES module. All 18 passed then with a temporary AES-GCM stand-in.

## Phase 2 presentation notes

**Public-key module.** “The public-key module solves two problems. OAEP lets the sender protect session key material using the recipient’s trusted public key, even when the sender and recipient share no secret yet. PSS lets a verifier check that the holder of the corresponding private key signed a message or a fresh challenge. AES-GCM protects the bulk payload because RSA-OAEP can encrypt only 190 bytes at a time with our parameters.”

**Demo.** Run `python -m pytest -v tests/test_rsa.py` from the repository root. Show the OAEP round trip, then show the rejection of ciphertext decrypted with the wrong private key and the rejection of a PSS signature after the message changes. Then show the hybrid test encrypting 4,096 bytes with Member 2’s AES module and rejecting a modified tag. The tests generate ephemeral keys in memory and display test outcomes without printing private key material.

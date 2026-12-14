# Member 5 report and demo: key management

Source material for the LaTeX report. Covers the key management module
(`modules/key_management.py`) against its interface in `docs/interfaces.md` §5.

## Literature survey

Key management decides how secret keys are generated, protected at rest,
identified and retired. The selection criteria are the quality of the random
source, resistance to password guessing against a stolen keystore, a stable way
to identify a public key, and compatibility with the suite's AES and RSA
modules.

### Random key generation

Session keys must be unpredictable. The module draws 32-byte keys from the
operating system's cryptographically secure generator through PyCryptodome's
`get_random_bytes`, which on each platform uses the OS source (for example
`getrandom`/`/dev/urandom` or `CryptGenRandom`). NIST treats an approved random
bit generator as the basis for symmetric keys; a 256-bit AES key needs 256 bits
of entropy. [NIST SP 800-133 Rev. 2, §4 and §6.1](https://csrc.nist.gov/pubs/sp/800/133/r2/final), [NIST SP 800-57 Part 1 Rev. 5, §5.6.1](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-57pt1r5.pdf#page=67).

### Protecting keys at rest with password-based encryption

A key written to disk in the clear is only as safe as the file system. The
module instead derives a storage key from the user's password with PBKDF2-SHA256
over a fresh 16-byte salt and 200,000 iterations, then encrypts the key material
with AES-256-GCM (Member 2's module). The salt defeats precomputation and the
iteration count raises the cost of each password guess against a stolen file;
GCM's tag makes tampering detectable. Loading re-derives the storage key and
fails if the password is wrong or the file was altered. [RFC 8018, §5.2
(PBKDF2)](https://www.rfc-editor.org/rfc/rfc8018#section-5.2), [NIST SP 800-38D
(GCM)](https://csrc.nist.gov/pubs/sp/800/38/d/final).

### Public-key fingerprints for trust

Before a client sends session key material to a server, it must know it has the
right public key. A fingerprint is a short hash of the key that a user can
compare out of band. The module hashes the key's canonical DER encoding with
SHA-256, so the same key always yields the same fingerprint regardless of PEM
formatting, and compares fingerprints in constant time. This supports the
handshake's requirement to verify a server key against a trusted value.
[FIPS 180-4 (SHA-256)](https://doi.org/10.6028/NIST.FIPS.180-4), [docs/network_protocol.md, rule 3].

### Key lifetime and rotation

Keys should not be used indefinitely. NIST describes a cryptoperiod after which a
key is retired. The module records a creation time and a 30-day lifetime, rejects
an expired key on load, and provides rotation that replaces the stored material
with a fresh key after confirming the current password. [NIST SP 800-57 Part 1
Rev. 5, §5.3](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-57pt1r5.pdf).

## Methodology

The module keeps stored keys in an encrypted JSON file per key, under a keystore
directory (`data/keys/`, which is in `.gitignore`, so no key is ever committed).
The directory can be redirected with `SCS_KEYSTORE_DIR`, which the tests use to
write only to pytest's temporary folder.

- **`generate_session_key` / `generate_session_keys`.** Return 32 random bytes,
  and an independent `(aes_key, hmac_key)` pair. The two keys share no material,
  satisfying the rule that AES and HMAC keys are separate
  (`docs/network_protocol.md`, rule 5).
- **`save_key` / `load_key`.** `save_key` derives a storage key from the password
  with PBKDF2-SHA256 over a fresh salt, seals the key with AES-256-GCM, and writes
  salt, nonce, ciphertext, tag and a creation time atomically. `load_key`
  re-derives the storage key and returns the plaintext only if the GCM tag
  verifies, so a wrong password or a modified file raises `ValueError`. The
  plaintext key never touches disk.
- **`get_fingerprint` / `verify_fingerprint`.** `get_fingerprint` returns the
  SHA-256 of the canonical DER public key as colon-separated hex.
  `verify_fingerprint` compares in constant time, ignoring case and colons, and
  returns False for an invalid key or a non-string expected value.
- **`rotate_key` / `is_key_expired`.** `rotate_key` authorizes with the current
  password (failing before any change on a wrong password), then stores fresh
  random material. `is_key_expired` and `load_key` reject a key past its
  lifetime; an unknown key is treated as expired.
- **Safety details.** Key names are restricted to a single path component, so a
  name cannot escape the keystore directory.

## Dependencies

Member 2's AES-256-GCM module seals stored keys; Member 3's RSA module provides
the public keys that are fingerprinted. Both were available and merged, so the
module is complete rather than partial. Member 1's handshake uses
`generate_session_keys` and `verify_fingerprint`.

## Test results

`tests/test_key_management.py` holds 19 tests, all passing. They cover 32-byte
independent session keys, the save/load round trip, rejection of a wrong
password, the stored file not containing the plaintext key, rejection of a
tampered file, a missing key, path-traversal rejection in key names, fingerprint
stability and uniqueness and PEM-versus-DER equivalence, fingerprint
match/mismatch with and without colons, rotation producing a new key and leaving
the key unchanged on a wrong password, and expiry rejecting an aged key. Tests
write only to pytest's temporary folder through `SCS_KEYSTORE_DIR` and never
print key material. The CI lint passes.

(The module's local test run on Windows can hit a `PermissionError` from
pytest's default temporary folder; this is an environment issue shared with
other modules' tests and does not occur on the Linux CI runner. Running with a
writable `--basetemp` passes all 19.)

## Phase 3 presentation notes

**Key management module.** "The module answers four questions. Where do keys come
from? The OS CSPRNG, 32 bytes each, AES and HMAC independent. How are they stored
so a stolen file is not a stolen key? PBKDF2 from the password plus AES-GCM, so
the plaintext is never on disk and tampering is caught. How does a client know it
has the right public key? A SHA-256 fingerprint it can compare out of band. When
does a key stop being used? After its lifetime, with rotation to replace it."

**Demo.** Run `python -m pytest -v tests/test_key_management.py` (add
`--basetemp=.pytest_tmp` on Windows if the default temp folder is blocked). Show
a save then load round trip, then a load with the wrong password failing, then a
tampered keystore file being rejected, then two different keys producing
different fingerprints, and finally an aged key being rejected as expired. The
tests generate their own keys and never print key material.

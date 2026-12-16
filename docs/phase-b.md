# Phase B integration and verification

Ain Shams University · CSE461 · 15 December 2026

Branch `feature/secure-integration`, starting at `39300c7`. Windows, Python 3.11.9 in .venv.
The team plan in docs/team-plan.html and docs/team-plan.pdf, the SRS and the interface agreement
were the available specifications. No separate original assignment file was found in this checkout.
This is an engineering handoff. Phase C measurements and the academic report remain separate.

## B7 — authorizing an encrypted connection

The encrypted welcome confirms server identity and handshake completion. A connection starts as a guest.
The server creates a ConnectionAccount per accepted socket. It uses Member 6's salted PBKDF2 hashes,
five-failure lockout and single-use RSA-PSS challenges. Only the authenticated user's public key can be
enrolled. The private signing key remains in client memory. The UI enrolls by authenticating with a password,
uploading the public key and signing out. Authentication by password or RSA creates an opaque one-hour token.
The token stays inside that server worker. It is never a request field. Sessions end on logout, expiry or
worker cleanup, including abrupt closure. Each valid chat request needs a valid session. A reconnect begins
with fresh directional keys and no login. See [packet details](network_protocol.md) and [API](interfaces.md).

One server lock protects compound operations on shared account state. This prevents concurrent registrations
from overwriting one another and lost lockout increments. Socket I/O stays outside the lock. The cost is
serialized password derivation. The existing handshake, GCM, HMAC and replay machinery were retained.

B5/B6 positive messaging tests now log in before the same exchanges. Guest rejection is independently tested.
The old placeholder test now checks that a disconnected client cannot authenticate. No local success is
accepted as authorization. Invalid duplicate JSON fields are rejected. Expired challenges are removed on
first verification, a cleanup issue found by the B9 fixture's final empty-store assertion.

## B8 — one controller for two interfaces

Both entry points accept host and port via main.py. Pin the server via explicit input or SCS_SERVER_FINGERPRINT.
The GUI reads form data before work starts, queues results for the Tk thread, serializes requests and waits
for worker cleanup during exit. Signing out clears the chat view. The CLI hides passwords and supports /quit,
disconnect and reconnect. Neither interface creates local login sessions. Offline access is limited to demos.
The AES demo includes parallel independent records. The key-management demo uses a context-local temporary
encrypted store so the normal keystore and other threads keep their own paths. Account tests use an isolated
test double for UI scripting and separate real-server tests for integration.

## B9 — verification evidence

The fixture starts the real accept loop on 127.0.0.1 with a dynamically assigned port, a temporary keystore,
a generated test password, readiness notification and bounded shutdown. It reloads the identity before and
after the run. The server interrupts outstanding sockets and joins workers. The tests check session and
challenge cleanup. A real Tk window and a scripted CLI separately drive the encrypted client.

| Requirement area | Evidence |
|---|---|
| FR-A1–A11, FR-A18–A22, NFR-S7/S8 | test_authentication, test_secure_client, test_phase_b. Registration races, simultaneous failures, uniform login rejection, expiry, unauthorized chat and token misuse |
| FR-A12–A17 | RSA enrollment, wrong keys, cross-connection responses, expiry and replay in authentication and TCP tests |
| FR-N1–N4 | test_handshake, test_secure_channel, test_secure_server and test_phase_b. Pin, invalid handshake and confirmations, plaintext, ciphertext, GCM tag, HMAC, counters, session ID, malformed JSON and interruption |
| FR-U1–U8, FR-U10–U11 | test_cli, test_gui and test_phase_b. Offline handling, masked forms, worker delivery, real chat, logout and close during reconnect |
| FR-U9 | Conditional plaintext development warning retired with the plaintext mode |
| FR-K1–K4, cryptographic demos | test_key_management, test_aes, test_rsa, test_hashing, test_tamper_demo and UI demo checks |

### Runs

| Gate | Observed |
|---|---|
| B6 baseline | pip check clean, Ruff clean, 395 passed in 74.45 s |
| B7 | 90 targeted, 407 full regression |
| B8 | 203 targeted, 412 full regression |
| B9 repeated | 149 passed three times across TCP, client, channel and handshake suites. After adding real Tk shutdown coverage, 18 accept-loop tests passed three times |
| Final regression | 430 passed with strict Tk warning handling. Ruff passed after the GUI test helper explicitly accepted its window argument. |
| Coverage | 430 passed in 53.05 s, 91% overall. 2,131 statements, 195 missed |

Coverage rose from 87% at B6. In the 430-test coverage run, network/server.py reached 85%,
network/accounts.py 93%, network/client.py 91%, modules/authentication.py 96%, ui/session.py 91%,
ui/cli.py 88% and ui/gui.py 89%. An earlier run also reached 91% overall with 191 missed. GUI shutdown can take different paths depending on worker completion timing. The interactive server identity utility remains the largest gap at 45%.
The HTML report is generated locally in htmlcov/index.html. Execution times vary with load.

### Reproduction

Use PowerShell from the folder containing main.py. The repeated runs also treated unhandled worker
exceptions as errors. The strict Tk warning flag is mandatory.

```powershell
$py = '.\.venv\Scripts\python.exe'
& $py -m pip check
& $py -m ruff check .
& $py -m pytest -q -W error::pytest.PytestUnraisableExceptionWarning
& $py -m pytest --cov=modules --cov=network --cov=ui --cov-report=term-missing --cov-report=html -W error::pytest.PytestUnraisableExceptionWarning
foreach ($round in 1..3) {
    & $py -m pytest -q tests/test_phase_b.py -W error::pytest.PytestUnraisableExceptionWarning -W error::pytest.PytestUnhandledThreadExceptionWarning
    if ($LASTEXITCODE -ne 0) { break }
}
```

### Limits and next steps

- This is an academic encrypted echo service. Static RSA transport has no forward secrecy.
- Accounts, sessions and challenges disappear on server restart. Client RSA enrollment keys last only in memory.
  Idle disconnect and expiry become visible on the next operation. The server uses a five-minute socket timeout.
- NFR-S6 is satisfied for uniform password login messages. Duplicate registration still reveals name availability
  as required by the registration workflow. Timing indistinguishability across all account states has not been established.
- Pin distribution requires a trusted independent channel. The B6 manual client script predates login and cannot
  demonstrate authorized chat. Use the [manual and screenshot guide](phase-b-manual.md).
- Automated runs used test identities only. The owner's live demonstration and screenshots are pending.
  CI, full compliance review, traffic inspection, performance measurements and graphs remain for later work.
  No Phase C or D work, report, Git staging, commits or publication were performed.

## Suggested local commits after review and authorization

Run from the project root. Review each group before staging and check the staged diff before committing.
The agent instructions include edits that predated this work. Review that file separately.
No verification scripts, real keys, generated reports or temporary files belong in these groups.

```powershell
git status --short
git diff
git add -- modules/authentication.py network/accounts.py network/client.py network/protocol.py network/server.py tests/test_secure_client.py tests/test_secure_server.py
git diff --cached
git commit -m "Enforce connection-bound password and RSA authentication over encrypted TCP"

git add -- modules/key_management.py ui/session.py ui/gui.py ui/cli.py ui/demos.py tests/fake_client.py tests/test_gui.py tests/test_cli.py
git diff --cached
git commit -m "Share verified client sessions across Tkinter and CLI and isolate crypto demos"

git add -- tests/test_phase_b.py docs/architecture.md docs/interfaces.md docs/member-6-authentication.md docs/network_protocol.md docs/requirements.md docs/test_plan.md docs/phase-b.md docs/phase-b-manual.md
git diff --cached
git commit -m "Exercise the real TCP server and document Phase B verification"

git diff -- agents.md
git add -- agents.md
git diff --cached
git commit -m "Record Phase B results and remaining integration guidance"
```

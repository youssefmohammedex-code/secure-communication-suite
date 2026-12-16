# Manual acceptance and screenshot checklist

**Run on 16 December 2026.** 29 rows passed and C-W1 to C-W3 were skipped (Wireshark is optional and was
not run). Results are recorded under [Results](#results-16-december-2026) below the table.
Prior screenshots and passing automation do not count as manual confirmation.
Use PowerShell in the repository folder containing main.py. Commands are keyed below.
Start the command once and reuse its window for following rows unless another window is requested.
Use only a disposable account on a controlled host. P and Q denote two different throwaway passwords
chosen privately, never the letters themselves. Enter them only in the hidden prompts or masked fields.
Use an independently trusted pin. Keep raw captures, account secrets, session identifiers and private paths
out of images. Save reviewed PNGs in docs/screenshots. For each ID record date, tester, actual outcome,
pass or fail and evidence filename. Pass only when every stated check holds and no secrets or traceback appear.
If a connection idles for five minutes, reconnect and sign in again. Finish other tests before interrupting the server.

```powershell
# PIN
.\.venv\Scripts\python.exe -m network.server_identity
# SERVER
.\.venv\Scripts\python.exe -m network.server
# GUI
.\.venv\Scripts\python.exe main.py 127.0.0.1 5000
# OFFLINE
.\.venv\Scripts\python.exe main.py 127.0.0.1 59999
# CLI
.\.venv\Scripts\python.exe main.py 127.0.0.1 5000 --cli
```

On the CLI enter the trusted pin when prompted. Enter 5 from the main menu before B8-11.
For demo checks require [ok] on positive and negative checks and no UNEXPECTED result.
Return with 7 from demos and exit with 6 from the main menu.

| ID and purpose | Preconditions | Command | Steps | Expected output and pass criteria | Screenshot |
|---|---|---|---|---|---|
| B7-01 · pin | Existing identity on trusted host | PIN | ` .\.venv\Scripts\python.exe -m network.server_identity` on the trusted server computer | Choose **2** and enter the existing keystore password privately. Copy the public fingerprint through a trusted channel. Never choose 1. Stop if loading fails. Repeat option 2 after restarting the server before creating accounts. Fingerprints must match. | `B7-01-pin.png` |
| B7-02 · server | B7-01 pin available | SERVER | `.\.venv\Scripts\python.exe -m network.server` in terminal A | Enter the existing keystore password. Check 127.0.0.1 port 5000, authentication required, replay protection and the same fingerprint. Leave running. | `B7-02-server.png` |
| B8-01 · connect | Running server and trusted pin | GUI | `.\.venv\Scripts\python.exe main.py 127.0.0.1 5000` in terminal B | Paste the verified value in Trusted fingerprint and press Reconnect. Expect Server verified and Not signed in. A configured SCS_SERVER_FINGERPRINT pre-fills the field. | `B8-01-connect.png` |
| B8-02 · bad pin | B8-01 connected | GUI | In that window change one hex digit in the trusted fingerprint, then Reconnect | Expect Offline, with only demos available. Restore the verified value and Reconnect before continuing. | `B8-02-bad-pin.png` |
| B8-03 · offline | Unused 59999 | OFFLINE | `.\.venv\Scripts\python.exe main.py 127.0.0.1 59999` in a spare terminal, using an unused port | Enter the trusted fingerprint and Reconnect. Expect Offline. Close this extra window. | `B8-03-offline.png` |
| B7-03 · guest | Guest connected | GUI | Open Chat, enter `guest test`, press Send, then revisit Chat | Signed-out notice, no echo. For server enforcement run the test below. | `B7-03-guest.png` |
| B7-04 · register | Guest, unused name | GUI | Account tab, create account `lab-alice` with P twice | Account created, password fields clear. Repeat registration to see duplicate rejection. | `B7-04-register.png` |
| B7-05 · wrong | Registered Alice | GUI | Sign in as `lab-alice` using a different throwaway password once | Uniform login error and lockout guidance. No chat authorization. | `B7-05-wrong.png` |
| B7-06 · login | Registered Alice | GUI | Sign in as `lab-alice` with P using Sign in with password | Signed in as lab-alice, Chat selected. | `B7-06-login.png` |
| B8-04 · chat | Signed in as Alice | GUI | Send `Hello مرحبا` | Server received: Hello مرحبا. Server console shows a secure message event without the text. | `B8-04-chat.png` |
| B8-05 · two clients | Alice still connected | GUI | In terminal C run `.\.venv\Scripts\python.exe main.py 127.0.0.1 5000`. Verify as above, register `lab-bob` with Q, sign in and send `Bob only` | Two independently signed-in windows. Alice receives no Bob echo. | `B8-05-two-clients.png` |
| B8-06 · logout | Both signed in | GUI | In Alice's window press Sign out. Attempt `guest again` in Chat. Send `still here` as Bob | Alice stays connected and cannot chat. Bob still gets an echo. | `B8-06-logout.png` |
| B8-07 · rsa | Alice signed out | GUI | On Alice's Account tab enter lab-alice and P, click Enroll RSA key, wait for confirmation, then Sign in with RSA key | Enrollment ends its password session. A fresh server challenge signs Alice in. Only the public key was enrolled. Keep the window open to retain the private key. | `B8-07-rsa.png` |
| B8-08 · reconnect | Alice signed in | GUI | Press Disconnect then Reconnect with the correct pin | Offline then Server verified, Not signed in. Sign in again before sending `fresh session`. | `B8-08-reconnect.png` |
| B7-07 · lockout | Bob signed in | GUI | In Bob's window sign out. Register a separate `lab-lock` account. Try five incorrect passwords then the correct one | No login even with the correct password. After five minutes reconnect with the trusted pin (idle timeout), then try the correct one again and expect success. | `B7-07-lockout.png` |
| B8-09 · cli | Running server | CLI | In another terminal run `.\.venv\Scripts\python.exe main.py 127.0.0.1 5000 --cli` | Enter the independently verified fingerprint if prompted. Choose 1, enter `lab-cli` and a new throwaway password twice. Choose 2, enter the same credentials, send `CLI hello`, then `/quit`. Expect an echo and Logged out. | `B8-09-cli.png` |
| B8-10 · cli rsa | CLI after logout | CLI | Same CLI, choose 3 with lab-cli and its password, then 4 with lab-cli | RSA login succeeds. Send `RSA hello`, type `/quit`, then 8 to disconnect and 7 to reconnect. Re-enter the trusted fingerprint if prompted. A fresh login is required. | `B8-10-cli-rsa.png` |
| B8-11 · aes | CLI menu 5 open | CLI | Choose demo 1. Use `Suite demo` if prompted. | AES-GCM text round trip, parallel independent records, fresh nonces, wrong key and tamper rejection | `B8-11-aes.png` |
| B8-12 · file | CLI menu 5 open | CLI | Choose demo 2. Use `Suite demo` if prompted. | Temporary file encryption and decryption, corrupted file rejected | `B8-12-file.png` |
| B8-13 · rsa | CLI menu 5 open | CLI | Choose demo 3. Use `Suite demo` if prompted. | RSA key generation, OAEP, PSS verification, invalid signature or changed data rejected, hybrid round trip | `B8-13-rsa.png` |
| B8-14 · hash | CLI menu 5 open | CLI | Choose demo 4. Use `Suite demo` if prompted. | SHA-256 digest and HMAC verification, changed data rejected | `B8-14-hash.png` |
| B8-15 · tamper | CLI menu 5 open | CLI | Choose demo 5. Use `Suite demo` if prompted. | Tampering and replay rejected | `B8-15-tamper.png` |
| B8-16 · keys | CLI menu 5 open | CLI | Choose demo 6. Use `Suite demo` if prompted. | Temporary encrypted key storage, loading, rotation, expiry check and matching versus unrelated fingerprints | `B8-16-keys.png` |
| B7-08 · enforcement | Prepared environment | `.\.venv\Scripts\python.exe -m pytest -v tests/test_secure_client.py -k "account_lifecycle or remote_rsa or credentials_encrypted"` | Run command in separate terminal. | Server denies guest chat, challenge replay rejected, credentials absent from captured packets and logs | `B7-08-enforcement.png` |
| B9-02 · end to end | Prepared environment | `.\.venv\Scripts\python.exe -m pytest -v tests/test_phase_b.py -W error::pytest.PytestUnraisableExceptionWarning` | Run command in separate terminal. | Real accept loop, isolated identity, tamper and reconnect checks pass | `B9-02-end-to-end.png` |
| B9-03 · ruff | Prepared environment | `.\.venv\Scripts\python.exe -m ruff check .` | Run command in separate terminal. | All checks passed | `B9-03-ruff.png` |
| B9-04 · regression | Prepared environment | `.\.venv\Scripts\python.exe -m pytest -q -W error::pytest.PytestUnraisableExceptionWarning` | Run command in separate terminal. | Full suite passes | `B9-04-regression.png` |
| B9-05 · coverage | Prepared environment | `.\.venv\Scripts\python.exe -m pytest --cov=modules --cov=network --cov=ui --cov-report=term-missing --cov-report=html -W error::pytest.PytestUnraisableExceptionWarning` | Run command in separate terminal. | Coverage total and htmlcov/index.html | `B9-05-coverage.png` |
| B9-01 · interruption | Alice logged in | GUI + SERVER | Press Ctrl+C in A. Send `interruption` from Alice. | Error, signed out, offline. Restart server, confirm same pin. Accounts reset. | `B9-01-interruption.png` |
| C-W1 · loopback | Only project on port 5000 | SERVER + CLI | Follow [traffic steps 1–3](traffic.md) | Only the chosen local TCP stream in view | `C-W1-loopback.png` |
| C-W2 · exchange | Capture in progress | CLI | Traffic steps 4–5 | Visible public hello and opaque encrypted_keys | `C-W2-handshake.png` |
| C-W3 · application | Same stream | CLI | Traffic steps 6–7 | Protected fields present, no plaintext marker in reassembled stream | `C-W3-protected.png` |

## Results (16 December 2026)

Tester: Youssef Elsayed (Member 4). Host: the trusted server laptop, Windows 11, Python 3.12.10,
server on 127.0.0.1:5000 with fingerprint `28:c4:bb:…:45:d2:f8`. All accounts were disposable
(`lab-alice`, `lab-bob`, `lab-lock`, `lab-cli`) with throwaway passwords. Evidence is in
[docs/screenshots](../screenshots); some filenames differ from the planned names above.

| ID | Time | Actual outcome | Result | Evidence |
|---|---|---|---|---|
| B7-01 | Before 20:59 | Option 2 loaded the existing identity; fingerprint matched the one shown at creation | Pass | Terminal output reviewed; no screenshot |
| B7-02 | Before 20:59 | 127.0.0.1:5000, authentication required, replay protection, same fingerprint | Pass | `B9-01-restart.png` shows the same banner |
| B8-01 | 20:59 | Server verified, Not signed in | Pass | `B8-01-connect.png` |
| B8-02 | 21:03 | Last digit changed: Offline, demos only; server logged HANDSHAKE REJECTED | Pass | `B8-02-bad-pin.png` |
| B8-03 | 21:03 | Port 59999: Offline, demos only | Pass | `B8-03-offline.png` |
| B7-03 | 21:04 | "Your session ended. Please sign in again." No echo | Pass | `B7-03-guest.png` |
| B7-04 | 21:04 | Account created, fields cleared; duplicate rejected | Pass | `B7-04-register.png`, `B7-04-register-duplicate.png` |
| B7-05 | 21:05 | Uniform error with lockout guidance; still Not signed in | Pass | `B7-05-wrong.png` |
| B7-06 | 21:05 | Signed in as lab-alice, Chat selected | Pass | `B7-06-login.png` |
| B8-04 | 21:05 | "Server received: Hello مرحبا"; server logged `[SECURE MESSAGE]` without the text | Pass | `B8-04-chat.png` |
| B8-05 | 21:07 | lab-bob signed in separately; "Bob only" echoed only to Bob | Pass | `B8-05-two-clients.png` |
| B8-06 | 21:08 | Alice signed out, stayed connected, could not chat; Bob got "still here" | Pass | `B8-06-logout.png` |
| B8-07 | 21:09 | Enrollment ended the password session; "Signed in as lab-alice with RSA challenge-response" | Pass | `B8-07-rsa-enroll.png`, `B8-07-rsa.png` |
| B8-08 | 21:09 | Offline, then Server verified and Not signed in; "fresh session" echoed after sign-in | Pass | `B8-08-disconnect.png`, `B8-08-reconnect.png` |
| B7-07 | 21:11–21:17 | Correct password refused after five failures; server timed out the idle connections; after reconnecting, the correct password signed in | Pass | `B7-07-lockout.png`, `B7-07-unlocked.png` |
| B7-08 | 21:15 | 3 passed, 39 deselected | Pass | `B7-08-enforcement.png` |
| B9-02 | 21:18 | 18 passed in 3.70 s | Pass | `B9-02-end-to-end.png` |
| B9-03 | 21:17 | All checks passed | Pass | `B9-03-ruff.png` |
| B9-04 | 21:19 | 445 passed in 32.66 s (446 after the fix below) | Pass | `B9-04-regression.png` |
| B9-05 | 21:21 | 2,151 statements, 167 missed, 92%; htmlcov written | Pass | `B9-05-coverage.png` |
| B8-09 | 21:33 | lab-cli registered and signed in; "CLI hello" echoed; Logged out | Pass | `B8-09-cli-login.png` |
| B8-10 | 21:33 | RSA login; "RSA hello" echoed; secure disconnect and verified reconnect | Pass | `B8-10-cli-rsa.png` |
| B8-11 | 21:33 | All [ok]; tamper and wrong key rejected | Pass | `B8-11-12-demos-aes.png` |
| B8-12 | 21:33 | Restored file hash matches; changed byte rejected | Pass | `B8-11-12-demos-aes.png` |
| B8-13 | 21:33 | OAEP, PSS and hybrid all [ok]; changed message and wrong key rejected | Pass | `B8-13-14-demos-rsa-hash.png` |
| B8-14 | 21:33 | SHA-256 and HMAC all [ok]; changed message and wrong key rejected | Pass | `B8-13-14-demos-rsa-hash.png` |
| B8-15 | 21:33 | All tampering and the replay rejected; genuine packets accepted | Pass | `B8-15-demo-tamper.png` |
| B8-16 | 21:33 | Key storage, rotation, expiry and fingerprint checks all [ok]; no UNEXPECTED | Pass | `B8-16-demo-keys.png` |
| B9-01 | 21:47–21:51 | After the fix: Ctrl+C stopped the listener at once; "interruption" gave "Connection lost", Not signed in, Offline. Restart showed the same fingerprint and lab-alice no longer existed | Pass | `B9-01-interruption.png`, `B9-01-server-shutdown.png`, `B9-01-restart.png`, `B9-01-accounts-reset.png`, `B9-01-ctrl-c-fixed.png` |
| C-W1 to C-W3 | — | Not run; Wireshark is optional | Skipped | — |

### Defect found and fixed during B9-01

The first B9-01 attempt (21:39) failed. On Windows, Ctrl+C did not stop the console server, because
it waited for clients with a blocking `accept()` that had no timeout. The interrupt only took effect
when another client connected. The tests had not caught this because they always pass a stop event,
which was the only case that set a timeout. `network/server.py` now always polls every 0.1 s and
prints "Shutting down..." the moment Ctrl+C arrives, with a note if sessions are still open. Each
open session ends on its client's next message or at the idle timeout. The regression test
`test_console_server_stops_on_ctrl_c` in `tests/test_phase_c.py` fails without the fix and passes
with it. After the fix, Ruff passed and the full strict suite passed 446 tests. B9-01 was then rerun
and passed.

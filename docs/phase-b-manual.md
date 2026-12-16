# Phase B manual verification and screenshot checklist

These are expected outcomes for a human demonstration. They are separate from automated results.
Use two or more PowerShell terminals in the VS Code folder containing main.py. If you opened the parent
folder, run `Set-Location .\secure-communication-suite` in each terminal first.
Keep the same server running through the account tests. Use new throwaway usernames if these names are taken.
Choose a new temporary password for each demo account. Below, P and Q mean those passwords, never the literal
letters. Type them only in masked or hidden prompts. Keep keystore passwords, tokens, session identifiers,
private material and personal paths out of screenshots. Use only the sample chat text. Save images in docs/screenshots.

## Start and verify

| Capture | Command or action | Input and expected result |
|---|---|---|
| B7-01-pin.png | ` .\.venv\Scripts\python.exe -m network.server_identity` on the trusted server computer | Choose **2** and enter the existing keystore password privately. Copy the public fingerprint through a trusted channel. Never choose 1. Stop if loading fails. |
| B7-02-server.png | `.\.venv\Scripts\python.exe -m network.server` in terminal A | Enter the existing keystore password. Check 127.0.0.1 port 5000, authentication required, replay protection and the same fingerprint. Leave running. |
| B8-01-connect.png | `.\.venv\Scripts\python.exe main.py 127.0.0.1 5000` in terminal B | Paste the verified value in Trusted fingerprint and press Reconnect. Expect Server verified and Not signed in. A configured SCS_SERVER_FINGERPRINT pre-fills the field. |
| B8-02-bad-pin.png | In that window change one hex digit in the trusted fingerprint, then Reconnect | Expect Offline, with only demos available. Restore the verified value and Reconnect before continuing. |
| B8-03-offline.png | `.\.venv\Scripts\python.exe main.py 127.0.0.1 59999` in a spare terminal, using an unused port | Enter the trusted fingerprint and Reconnect. Expect Offline. Close this extra window. |

## Accounts and chat

Use the GUI launched above for every row except the explicit commands. The server echoes each client's own
messages. This is not a broadcast room.

| Capture | Input and action | Expected result |
|---|---|---|
| B7-03-guest.png | Open Chat, enter `guest test`, press Send, then revisit Chat | Signed-out notice, no echo. For server enforcement run the test below. |
| B7-04-register.png | Account tab, create account `lab-alice` with P twice | Account created, password fields clear. Repeat registration to see duplicate rejection. |
| B7-05-wrong.png | Sign in as `lab-alice` using a different throwaway password once | Uniform login error and lockout guidance. No chat authorization. |
| B7-06-login.png | Sign in as `lab-alice` with P using Sign in with password | Signed in as lab-alice, Chat selected. |
| B8-04-chat.png | Send `Hello مرحبا` | Server received: Hello مرحبا. Server console shows a secure message event without the text. |
| B8-05-two-clients.png | In terminal C run `.\.venv\Scripts\python.exe main.py 127.0.0.1 5000`. Verify as above, register `lab-bob` with Q, sign in and send `Bob only` | Two independently signed-in windows. Alice receives no Bob echo. |
| B8-06-logout.png | In Alice's window press Sign out. Attempt `guest again` in Chat. Send `still here` as Bob | Alice stays connected and cannot chat. Bob still gets an echo. |
| B8-07-rsa.png | On Alice's Account tab enter lab-alice and P, click Enroll RSA key, wait for confirmation, then Sign in with RSA key | Enrollment ends its password session. A fresh server challenge signs Alice in. Only the public key was enrolled. Keep the window open to retain the private key. |
| B8-08-reconnect.png | Press Disconnect then Reconnect with the correct pin | Offline then Server verified, Not signed in. Sign in again before sending `fresh session`. |
| B7-07-lockout.png | In Bob's window sign out. Register a separate `lab-lock` account. Try five incorrect passwords then the correct one | No login even with the correct password. After five minutes try the correct one again and expect success. |
| B8-09-cli.png | In another terminal run `.\.venv\Scripts\python.exe main.py 127.0.0.1 5000 --cli` | Enter the independently verified fingerprint if prompted. Choose 1, enter `lab-cli` and a new throwaway password twice. Choose 2, enter the same credentials, send `CLI hello`, then `/quit`. Expect an echo and Logged out. |
| B8-10-cli-rsa.png | Same CLI, choose 3 with lab-cli and its password, then 4 with lab-cli | RSA login succeeds. Send `RSA hello`, type `/quit`, then 8 to disconnect and 7 to reconnect. Re-enter the trusted fingerprint if prompted. A fresh login is required. |

## Standalone demonstrations

Use the same CLI command above, choose **5** once, then the numbers below. In the GUI use Crypto Demos,
select the corresponding title and run it. Enter `Suite demo` for message prompts or press Enter to use defaults.
These demonstrations are independent of account login. Expected negative checks should say REJECTED and [ok].
Capture the result lines, cropping identifiers and any unrelated terminal history.

| Choice | Expected evidence | Capture |
|---|---|---|
| 1 | AES-GCM text round trip, parallel independent records, fresh nonces, wrong key and tamper rejection | B8-11-aes.png |
| 2 | Temporary file encryption and decryption, corrupted file rejected | B8-12-file.png |
| 3 | RSA key generation, OAEP, PSS verification, invalid signature or changed data rejected, hybrid round trip | B8-13-rsa.png |
| 4 | SHA-256 digest and HMAC verification, changed data rejected | B8-14-hash.png |
| 5 | Tampering and replay rejected | B8-15-tamper.png |
| 6 | Temporary encrypted key storage, loading, rotation, expiry check and matching versus unrelated fingerprints | B8-16-keys.png |

Use 7 to return from demos, then 6 to exit. Close GUI clients. To test interruption, sign in again in one
window, stop the server with Ctrl+C and send `interruption`. Expect a connection error and signed-out state
on the next operation. Capture B9-01-interruption.png. Restarting loses the in-memory accounts, not the RSA identity.

## Automated evidence you can reproduce

Run from the same folder. These commands use isolated test identities and do not require your live server.
Capture the test names and summary, never local variables.

| Command | Expected evidence | Capture |
|---|---|---|
| `.\.venv\Scripts\python.exe -m pytest -v tests/test_secure_client.py -k "account_lifecycle or remote_rsa or credentials_encrypted"` | Server denies guest chat, challenge replay rejected, credentials absent from captured packets and logs | B7-08-enforcement.png |
| `.\.venv\Scripts\python.exe -m pytest -v tests/test_phase_b.py -W error::pytest.PytestUnraisableExceptionWarning` | Real accept loop, isolated identity, tamper and reconnect checks pass | B9-02-end-to-end.png |
| `.\.venv\Scripts\python.exe -m ruff check .` | All checks passed | B9-03-ruff.png |
| `.\.venv\Scripts\python.exe -m pytest -q -W error::pytest.PytestUnraisableExceptionWarning` | Full suite passes | B9-04-regression.png |
| `.\.venv\Scripts\python.exe -m pytest --cov=modules --cov=network --cov=ui --cov-report=term-missing --cov-report=html -W error::pytest.PytestUnraisableExceptionWarning` | Coverage total and htmlcov/index.html | B9-05-coverage.png |

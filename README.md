# Secure Communication Suite

Ain Shams University • Faculty of Engineering • CSE461 Cryptography and Security • Fall 2026

This Python teaching project connects a Tkinter or terminal client to a threaded TCP echo service. Its objectives are to establish trust before transmitting credentials, enforce user permissions on the server, detect altered or repeated records and measure the cost of those decisions. Each user receives their own echo. There is no client-to-client delivery.

## How it fits together

Both interfaces use ui/session.py and network/client.py. The client checks a trusted SHA-256 public-key fingerprint, transports fresh directional keys with RSA-2048 OAEP and checks transcript confirmations. The encrypted welcome establishes guest access. AES-256-GCM protects the JSON payload. Separate HMAC-SHA256 keys authenticate the envelope including counters. The server checks a connection-specific session before every echo. Password verification uses salted PBKDF2-HMAC-SHA256. Enrolled users can sign a fresh challenge with RSA-PSS.

| Member | Responsibility | Main paths |
|---|---|---|
| 1 | Integration lead, networking, PR review and protocol | main.py, network/ |
| 2 | AES, files, concurrency and presentation coordination | modules/aes_module.py, benchmarks/bench_aes.py |
| 3 | RSA encryption, signatures, hybrid scheme and literature | modules/rsa_module.py |
| 4 | Hashes, HMAC, performance evidence and analysis | modules/hashing_module.py, benchmarks/results/ |
| 5 | Key lifecycle, storage and report editing | modules/key_management.py |
| 6 | Requirements, accounts, GUI and CLI | modules/authentication.py, ui/ |

## First run on Windows

The verified environment used Windows and CPython 3.11.9. Use Python 3.11 with Tcl/Tk, pip, a desktop session for GUI tests and separate PowerShell windows. Start each in the extracted folder containing main.py. Use a short local path. Only create a virtual environment on a fresh installation.

```powershell
py -3.11 -m venv .venv
$py = '.\.venv\Scripts\python.exe'
& $py -m pip install -r requirements.txt
& $py -m pip install -r benchmarks/requirements.txt
& $py -m pip check
& $py main.py --help
```

The first manifest includes PyCryptodome, pytest, pytest-cov and Ruff. The second supplies plotting tools. Repeat the $py assignment in each terminal.
The default client is the Tkinter GUI. Use `--cli` for the terminal client. If Tkinter cannot be imported, the launcher falls back to the CLI.

## Identity and startup

- Existing installation: `& $py -m network.server_identity`, option **2** only. Enter the keystore password
  in the terminal. Copy only the public fingerprint through an independently trusted channel.
  Stop on a failure. Check the directory, expiry and password. Never replace an identity to work around a failure.
- First installation on a **new empty test machine only**: choose a new empty private directory for
  SCS_KEYSTORE_DIR. In the server terminal set `$env:SCS_KEYSTORE_DIR = Join-Path $env:TEMP ([guid]::NewGuid().ToString())`.
  Run `& $py -m network.server_identity`, option **1**, enter a unique test keystore password twice.
  Then verify with option 2 in the same terminal. This creates a separate temporary test identity.
  Never use that procedure on the existing server. In normal operation the default is data/keys under
  the working directory. Keep the same directory across restarts.
- Server terminal: `& $py -m network.server`. Enter the password privately. Compare the displayed pin.
  Default 127.0.0.1 port 5000. Keep this process running. Stop with Ctrl+C.
- Other terminals: define $py as above. Launch `& $py main.py 127.0.0.1 5000` or
  `& $py main.py 127.0.0.1 5000 --cli`. Provide the verified pin via the GUI or CLI.
  Alternatively set `$env:SCS_SERVER_FINGERPRINT = Read-Host 'Independently verified public fingerprint'`.
  The CLI uses the environment value when set. Recheck it if the server changes. Never paste a private key.
- Use [the test plan](docs/phase-c/acceptance.md) for live checks. Automated checks never require this running server.


## Use the service

1. In the GUI use Trusted fingerprint and Reconnect. Confirm Server verified and Not signed in. In the CLI use 7 to reconnect if needed.
2. Register a disposable username and confirm a password (CLI 1). Registration leaves you signed out. Use password login (2), send a short message and compare the echo. Log out with the GUI control or /quit in chat.
3. While signed out, enroll an RSA key (3) using the account password. Use RSA login (4) in the same client process. Sign out again. Disconnect (8) or exit (6).
4. Use standalone demos (5) even when disconnected. Try a text and scratch-file AES round trip, independent parallel records, RSA, hashing, tamper detection and temporary key storage. Keep real files and keys outside demonstrations.

## Regression and measurements

```powershell
$py = '.\.venv\Scripts\python.exe'
& $py -m ruff check .
& $py -m pytest -q -W error::pytest.PytestUnraisableExceptionWarning
& $py -m pytest --cov=modules --cov=network --cov=ui --cov-report=term-missing --cov-report=html -W error::pytest.PytestUnraisableExceptionWarning
& $py -m coverage report --include="modules/*,network/*,ui/*" --fail-under=80
& $py -m coverage json -o "$env:TEMP\scs-phase-c-coverage.json"
& $py -m scripts.check_evidence
& $py -m scripts.tamper_demo
& $py -m scripts.md5_vs_sha256_demo
```

Open htmlcov/index.html locally. tests/ includes isolated real socket and UI checks. scripts/ contains evidence validation, cleanup checks, the tamper demonstration and the MD5 collision demonstration. CI fails if application code coverage drops below 80%. See the [test plan](docs/test_plan.md).

### Headless Linux verification

The GitHub Actions `CI` workflow runs the `tests` job on Ubuntu with Python 3.12. A Tk window needs a display even when the test immediately hides it. On Ubuntu with the project dependencies installed and a Tk-enabled Python interpreter, run the full suite under a virtual display.

```bash
sudo apt-get update
sudo apt-get install -y xvfb xauth python3-tk
xvfb-run -a python -m pytest -v -rs --cov=. --cov-report=term-missing
```

CI also checks the pytest XML report and fails on any skipped test. The CI coverage scope (`.`) includes tests and tools. The Windows statement coverage figure below covers only `modules`, `network` and `ui`.

The keystore accepts only a JSON object with unique fields. A deeply nested array can exceed the decoder's recursion limit or decode into a list. Both cases raise `ValueError` with `Key file is corrupt` before any key material is returned.

## Performance and figures

Run separately from tests on an idle machine. These commands replace only generated Phase C results.
Preserve the original evidence first when comparing machines.

```powershell
& $py -m benchmarks.phase_c
& $py -m benchmarks.plot_phase_c "$env:TEMP\scs-phase-c-coverage.json"
```

To rebuild the PNGs from the checked measurements without changing coverage data, use
`& $py -m benchmarks.plot_phase_c`. All paths are under benchmarks/results/phase-c.
The older CSV files one directory above belong to the earlier team measurements, including simulated
message costs. Do not mix the two runs.
## Troubleshooting and scope

- Connection refused or port busy? Check the single server process, address and port. After idle closure reconnect and log in again.
- Verification failed? Compare the operator's pin independently. Check the selected key directory, password and expiry. Stop on mismatch. Never bypass the check.
- Sign-in denied? Five failed password attempts can lock an account for five minutes. Accounts vanish on restart. A new client process needs fresh enrollment.
- Tk import or window failure? Install Tcl/Tk with Python and use an interactive desktop. For missing imports check the selected interpreter and both manifests.

Academic demonstration only. Static RSA has no forward secrecy. Manual trust distribution, volatile accounts, username availability disclosure, a shared account lock and finite worker capacity limit deployment. Use a reviewed standard protocol for real services.

## Evidence guide

Start with [current architecture and sequences](docs/delivery/flows.md), [requirements](docs/requirements.md), [interfaces](docs/interfaces.md) and [packet format](docs/network_protocol.md). See [Phase B history](docs/phase-b.md), [Phase C evidence](docs/phase-c/README.md), [security review](docs/phase-c/security.md), [measurement analysis](docs/phase-c/performance.md) and [manual checklist](docs/phase-c/acceptance.md). Earlier milestone counts and plaintext screenshots describe development only.

## Final verification • 16 December 2026

Implementation and verification are complete. On Windows with CPython 3.11.9, Ruff passed and all 446 automated tests passed in the final run on 16 December 2026. The coverage run exercised 1,993 of 2,157 application statements (92.40%). The dedicated integration run passed 23 tests, and GitHub CI on Ubuntu (Python 3.12) passes all 446 tests with none skipped.

All 29 manual acceptance checks in [docs/phase-c/acceptance.md](docs/phase-c/acceptance.md) passed on 16 December 2026, each with a screenshot in `docs/screenshots/`. They cover registration, password and RSA login, lockout, encrypted English and Arabic messaging, concurrent clients, reconnection, the CLI, the cryptographic demonstrations, and server interruption and restart. Acceptance found one defect, Ctrl+C not stopping the Windows console server, which was fixed with a regression test in pull request #21. The optional Wireshark capture was not run. The dated Phase B and C records retain their original results and checklist states.

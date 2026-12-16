# C9 · Reproduce the Windows checks

Start in the repository folder containing main.py. The verification machine used the existing Python 3.11.9
.venv on Windows 11. Activation is optional. A separate clean checkout without .venv can start with
`py -3.11 -m venv .venv`. Do not recreate the owner's existing environment. On a clean machine use a
Python build with Tcl/Tk and run these commands. Only the first two install dependencies.

```powershell
$py = '.\.venv\Scripts\python.exe'
& $py -m pip install -r requirements.txt
& $py -m pip install -r benchmarks/requirements.txt
& $py -V
& $py -m pip check
& $py -m pip list
& $py -c "import tkinter, Crypto, matplotlib; print(tkinter.TkVersion, Crypto.__version__, matplotlib.__version__)"
& $py main.py --help
```

Run `& $py -m scripts.check_evidence` after generating all measurements and plots.

The local check used pip check and an offline dry run against both manifests in the installed environment.
It did not rebuild .venv or install into it. Versions are recorded in the benchmark environment JSON.
The manifests do not lock versions. The CI workflow uses Linux and Python 3.12 with a narrower Ruff selection.
Hosted CI and a clean-machine installation are unverified.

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
- Use [the test plan](acceptance.md) for live checks. Automated checks never require this running server.

## Automated gates

```powershell
$py = '.\.venv\Scripts\python.exe'
& $py -m ruff check .
& $py -m pytest -q -W error::pytest.PytestUnraisableExceptionWarning
& $py -m pytest --cov=modules --cov=network --cov=ui --cov-report=term-missing --cov-report=html -W error::pytest.PytestUnraisableExceptionWarning
& $py -m coverage json -o "$env:TEMP\scs-phase-c-coverage.json"
foreach ($round in 1..3) {
    & $py -m pytest -q tests/test_network.py tests/test_secure_client.py tests/test_secure_server.py tests/test_authentication.py tests/test_gui.py tests/test_cli.py tests/test_phase_b.py tests/test_phase_c.py -W error::pytest.PytestUnraisableExceptionWarning -W error::pytest.PytestUnhandledThreadExceptionWarning -W error::ResourceWarning --tb=short
    if ($LASTEXITCODE -ne 0) { break }
}
& $py -m scripts.verify_cleanup
```

The cleanup script compares live Python threads, GC-visible open sockets and file metadata before/after
pytest in one process. It checks the account store after teardown. It does not enumerate unrelated machine
traffic or guarantee OS-level leak freedom. See [wire checks](traffic.md) for the focused command.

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

## Git hygiene

```powershell
git status --short --branch
git diff --check
git ls-files
git check-ignore data/keys/server_identity.json .venv/Scripts/python.exe htmlcov/index.html .coverage demo.pcapng demo.sqlite
```

No matching private-key file, virtual environment, runtime database, capture, local data or cache paths
were found in the tracked index. The private-key header search matched test assertions in test_rsa and
test_server_identity only. This is a targeted inventory check, not certification of every historical blob.
Capture and local database extensions were added to .gitignore. Existing verification scripts remain untracked.
Keep generated HTML, credentials, keystores and local captures out of commits and the eventual submission.
Review the mixed uncommitted Phase B/C changes with git diff and use explicit paths. No git add . command.

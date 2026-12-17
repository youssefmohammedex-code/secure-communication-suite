# Secure Communication Suite — Agent Instructions

## Project Context

- University: Ain Shams University
- Course: CSE461 Cryptography and Security
- Project: Secure Communication Suite
- Language: Python 3.11.9
- Operating system: Windows
- Development environment: VS Code and PowerShell
- Virtual environment: .venv
- Current working branch: main (protected; every change goes through a pull request)
- Project deadline: December 18, 2026
- Project owner role: Member 1 and integration lead

## Project Objectives

Build a complete secure communication application integrating symmetric encryption, asymmetric encryption, hashing, integrity verification, key management, authentication and TCP networking.

The project is an academic implementation, not a production replacement for TLS.

## Team Responsibilities

- Member 1: TCP networking, secure communication protocol, integration, replay protection and final integration.
- Member 2: AES-256-GCM encryption, file encryption and parallel processing.
- Member 3: RSA-2048, RSA-OAEP, RSA-PSS and hybrid encryption.
- Member 4: SHA-256, HMAC-SHA256, integrity verification, benchmarks and testing.
- Member 5: Key generation, encrypted keystore, fingerprints and key lifecycle management.
- Member 6: Authentication, session management, GUI, CLI and requirements.

## Current project status • 17 December 2026

Implementation and verification are complete. On Windows with CPython 3.11.9, Ruff passed and all 446 automated tests passed in the final run on 16 December 2026. The coverage run exercised 1,993 of 2,157 application statements (92.40%). The dedicated integration run passed 23 tests, and GitHub CI on Ubuntu (Python 3.12) passes all 446 tests with none skipped.

All 29 manual acceptance checks in [docs/phase-c/acceptance.md](docs/phase-c/acceptance.md) passed on 16 December 2026, each with a screenshot in `docs/screenshots/`. They cover registration, password and RSA login, lockout, encrypted English and Arabic messaging, concurrent clients, reconnection, the CLI, the cryptographic demonstrations, and server interruption and restart. Acceptance found one defect, Ctrl+C not stopping the Windows console server, which was fixed with a regression test in pull request #21. The optional Wireshark capture was not run. The dated Phase B and C records retain their original results and checklist states.

The final report, presentation and code archive are prepared outside the repository. Team review, meeting minutes and submission remain with the team.

The GUI is the default and `--cli` selects the terminal. Both use the same server-enforced authentication. The academic report is handled separately. Git integration, hosted CI and submission are separate from local verification. Keep the original identity untouched. Do not stage, commit, push, merge or submit without explicit authorization.

## Historical Phase B record

B1 through B6 were completed by the team. B7 through B9 were integrated and tested on the working branch.

- B1: Persistent encrypted RSA server identity.
- B2: Trusted server fingerprint.
- B3: RSA-based secure handshake.
- B4: Handshake security tests and Tkinter test resource cleanup.
- B5: Encrypted multi-client TCP server.
- B6: Permanent encrypted TCP client (39300c7). The owner completed manual verification.
- B7: Account operations and authorization over SecureChannel. Tokens stay with the server worker.
- B8: GUI and CLI share ui/session.py. Offline use is limited to standalone demos.
- B9: tests/test_phase_b.py uses start_server with a temporary encrypted identity, port zero,
  readiness callback and stop event. Keep the Tk test cleanup on the main thread.

December 15, 2026: B6 395 passing, B7 407, B8 412. Phase B coverage run passed 430 tests,
91% statement coverage (2,131 statements, 195 missed on the final run). Ruff passed. The 18 real-server tests
passed three consecutive times. Recheck after changes. See docs/phase-b.md and docs/phase-b-manual.md.
Interactive owner verification and screenshots remain pending. Never use real accounts in tests.

## Historical Phase C record

Phase C automated work completed 15 December 2026 on the mixed Phase B/C working tree.
Read docs/phase-c/README.md, security.md, performance.md and reproduce.md before changes.
The course specification is in the Project folder two levels above this repository.
Baseline 430 passed. Strict regression and coverage each passed 436 tests. Coverage 1,983/2,151
statements (92%). Ruff clean. Three repeated 189-test runs and a separate resource check passed.
97 benchmark cases, 679 samples, 13 PNGs in benchmarks/results/phase-c. No measured parallel AES speedup.
Keep existing evidence intact. Use scripts.check_evidence for reconciliation and scripts.verify_cleanup
for isolated resource checks. Preserve per-frame deadlines, key parser bounds and locked-login hashing.
All 32 manual checks in docs/phase-c/acceptance.md, Wireshark and hosted CI remain unconfirmed.
Review the traceability exceptions including username availability before claiming full compliance.

## Historical Phase D status • 15 December 2026

The authorized delivery preparation is complete as a draft. See ../Delivery-DRAFT/Checklist.md,
Git-integration.md, Viva.md, Report-DRAFT.docx and PDF, Presentation-DRAFT.pptx and Code-DRAFT.zip.
The entry point is README.md and editable diagrams are in docs/delivery/flows.md.
The working tree includes uncommitted changes after 39300c7. Never assume HEAD reproduces this build.

Ruff and pip check passed. Strict regression passed 436 in 78.28 s and coverage passed 436 in
77.35 s with 1,983 of 2,151 statements exercised (92.19%). The 93-file archive was extracted
and passed 436 in 42.17 s with a new Python 3.11 environment. Isolated startup used disposable
input and a temporary identity. The original identity must remain untouched.
The Phase C matrix and 97 benchmark cases are historical measurements. Preserve the original results.
All 32 final manual evidence entries, human review, names, IDs, logo, submission details and hosted CI
remain open. Do not stage, commit, publish, merge or submit without explicit authorization.

Phase A was intentionally skipped. Preserve measured results, original verification logs and genuine screenshots.

## Security Architecture

- AES-256-GCM with fresh nonces.
- RSA-2048 OAEP using SHA-256.
- RSA-PSS digital signatures.
- HMAC-SHA256 with constant-time verification.
- Four distinct directional session keys.
- Persistent encrypted server RSA identity.
- Explicitly trusted server fingerprint.
- Fresh handshake challenge.
- Handshake transcript authentication.
- Session-specific replay protection.
- Strict packet validation.
- Encrypted application messages.
- Length-prefixed TCP JSON packets.
- No plaintext fallback.

Never weaken security checks to make tests pass.
Static RSA key transport provides no forward secrecy. Keep the encrypted welcome and graceful disconnect.
Use an independently verified fingerprint. Never initialize a replacement identity to fix a load failure.

## Integration References

- Read README.md, docs/interfaces.md, docs/requirements.md, docs/architecture.md,
  docs/network_protocol.md and applicable agent instructions before changing code.
- Check older plans and test counts against the implementation. Preserve frozen signatures.
  Apply FR-A1 through FR-A22, NFR-S6 and NFR-S7. Keep FR-A19 tokens distinct from
  transport IDs. Validate each chat request on the server. Never restore local UI authentication.
- The encrypted welcome only authenticates the transport. One pending RSA challenge belongs to
  one connection and username. Only public enrollment keys may leave the client.
- Account state is volatile. Server workers serialize store operations, including PBKDF2.
  The UI detects idle loss or expiry on the next operation. Duplicate registration reports failure.
  The B6 verification script lacks login. Use the current GUI, CLI and Phase B guide.
- Follow the README's protected-main PR workflow with passing CI, an up-to-date branch
  and squash merge. Coordinate review with the lead as requested by docs/interfaces.md.
  The README says formal approval is not required by branch rules. Owner authorization still applies.

## Development Rules

1. Inspect existing files before making changes.
2. Read existing project documentation, requirements, interfaces and agent.md.
3. Preserve the established team interfaces whenever possible.
4. Work on one integration milestone at a time.
5. Do not unnecessarily rewrite working cryptographic modules.
6. Add regression tests for security-related fixes.
7. Do not delete failing tests simply to obtain a passing test suite.
8. Explain obsolete test expectations before updating them.
9. Do not suppress warnings or linting errors without justification.
10. Never expose passwords, private keys, session keys or sensitive keystore contents.
11. Never hardcode real credentials or trusted fingerprints.
12. Never automatically trust an unknown server.
13. Never merge any branch without explicit approval.
14. Never commit or push without explicit approval.
15. Do not use git add . without reviewing every affected file.
16. Preserve unrelated user changes and temporary verification scripts.
17. Do not regenerate the persistent server identity without approval.
18. Do not write the final academic report until implementation is complete.

## Testing Requirements

Use the existing virtual environment.

Run targeted tests after every implementation change.

Run Ruff:

python -m ruff check .

Run the full test suite with strict handling of Tkinter unraisable warnings:

python -m pytest -q -W error::pytest.PytestUnraisableExceptionWarning

Run coverage:

python -m pytest --cov=modules --cov=network --cov=ui --cov-report=term-missing --cov-report=html -W error::pytest.PytestUnraisableExceptionWarning

If a command cannot run, report the exact blocker. Never claim that tests passed without executing them.

## Communication Requirements

The project owner prefers beginner-friendly, detailed explanations.

For every milestone, provide:

- What is being implemented and why.
- Files inspected.
- Files modified or created.
- Implementation decisions.
- Commands executed.
- Actual test and coverage results.
- Remaining limitations.
- Manual verification instructions.
- Screenshots required for the final report.
- Proposed Git commit message.

Clearly distinguish expected results from verified results.

Stop after completing the requested milestone and wait for approval before proceeding to the next one.

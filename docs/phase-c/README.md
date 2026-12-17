# Phase C verification record

Ain Shams University · CSE461 · 15 December 2026 · feature/secure-integration

> **Update, 16 December 2026.** Manual acceptance is complete: all 29 checks in [acceptance.md](acceptance.md) passed with screenshots, and the three optional Wireshark checks were not run. The final suite has 446 tests and GitHub CI passes on `main`. The record below is kept as written on 15 December.

**Automated work complete. Human acceptance pending.** The six course feature areas have working
implementations and automated evidence. This record is for verification, not submission. No final
report, presentation, archive, commit, push or merge was made.

| Evidence | Purpose |
|---|---|
| [Traceability CSV](traceability.csv) | Course, SRS and team scope, responsibilities, implementation, verification, status and open actions |
| [Integrated review](security.md) | Findings, fixes, regression evidence and limitations |
| [Test runs](runs.csv) · [Module coverage](../../benchmarks/results/phase-c/coverage.csv) | Counts, wall times, repeat and resource checks, coverage measurements |
| [Performance](performance.md) | Methodology, all 13 charts, CSV data, environment and interpretation |
| [Wire verification](traffic.md) | Automated socket checks and separate manual capture instructions |
| [Manual acceptance](acceptance.md) | All 32 test IDs, steps, screenshot names and the 16 December results |
| [Reproduction](reproduce.md) | Environment, identity, startup, checks, graph generation and Git hygiene |

## Baseline and scope

HEAD 39300c7 (B6), preceded by dc98f36, bdba9b5 and be02016. B7–B9 were present as uncommitted
work, including new files. The starting tree also included local agent instructions, docs and four
untracked review/verification scripts. Preserve them. A checkout of HEAD alone cannot reproduce this run.
Reviewed README, agents.md, docs/project_plan.md, team-plan.html, requirements.md, interfaces.md,
architecture.md, network_protocol.md, phase-b.md, manual and test plans, modules, TCP stack,
controller and entry points, benchmark implementations, tests and CI. Tests used the existing .venv.
The tracked tree also contains .github, scripts, historical benchmark evidence and screenshots.
The existing server identity was neither initialized nor replaced during verification.

## C2 · Requirements interpretation

The original five-page CSE461 Project Specification.pdf was located two levels above this repository,
in the Project directory, after the Phase B search. SHA-256 of the reference file:
`D7BD85865D904A5F9A402A0330548E80E6B059DF1322B223BE93CF979EC7FFCF`.
The team plan and SRS are local design choices. The course permits choices of algorithms. AES,
RSA, SHA-256 and password authentication cover the listed alternatives. The PDF includes a worker
example. It does not set a speedup threshold or require implementing all alternative algorithms.
Both UIs, GCM, PSS, HMAC, hybrid encryption, extra challenge login, parallel comparisons and graphs
extend that baseline. The team plan itself lists library permission as an instructor question.
The course's skeleton uses Crypto. Confirm any separate instructor ruling before submission.

IDs SPEC-1 through SPEC-6 are local references to the page 1 features and corresponding user stories.
Other uppercase course IDs summarize pages 1–5, including the submission and evaluation criteria.
SRS identifiers and requirement descriptions come from the local SRS. M and S are its priority codes.
CSV paths are repository-relative. Bare CSV evidence names refer to benchmarks/results/phase-c/.
Manual IDs refer to acceptance.md. Combined IDs such as B8-11/12 mean B8-11 and B8-12.
A satisfied engineering row has code or document evidence. It does not assert human acceptance.
Tests are mapped by suite, including shared integration suites. Results are not a grade.

| Scope | Satisfied | Partial | Not satisfied | Not applicable |
|---|---:|---:|---:|---:|
| Team SRS, 65 | 59 | 5 | 0 | 1 |
| Course features, deliverables and process, 17 | 11 | 2 | 4 | 0 |
| Additional team checks, 5 | 3 | 1 | 1 | 0 |
| Total, 87 | 73 | 8 | 5 | 1 |

The five partial SRS items are username privacy, perceived latency, detailed attribution of message
costs, hosted CI and review history. The plaintext warning is obsolete. The two partial course items
concern phase-question evidence and process records. Missing course submissions are presentation/demo
evidence, the Word/PDF report, ZIP and actual submission. The team-only physical deletion guarantee
is unresolved and the optional MD5 collision comparison is absent. No historical minutes or demonstrations
were invented. Meeting templates alone do not demonstrate attendance.

### Phase questions from page 3

| Phase | Q1 | Q2 | Q3 |
|---|---|---|---|
| Design | Crypto, key management, authentication, network and UI components | AES-GCM, OAEP, PSS, SHA-256, HMAC and PBKDF2 | The [interface agreement](../interfaces.md) assigns each API and caller |
| Cryptography | Fresh nonce and GCM verify-before-release for records and files | RSA transports keys and verifies signatures | HMAC authenticates messages. A plain digest alone requires a trusted reference |
| Keys and accounts | Pin the public key, wrap session material and authenticate encrypted storage | Password or registered-key challenge | Derive and compare the password hash or verify a fresh account-bound signature. Issue a server-held session |
| Integration | Shared UI controller calls SecureClient and a per-socket worker validates requests | Unit, negative, concurrency, real loopback, GUI, resource and performance cases | Protected TCP echo checks independent directional MACs, tags, counters and user authorization |

## C1 and C4 · Execution results

The original 430 tests passed in 105.24 s. The initial and final Ruff checks passed. Benchmark script
development raised dict-constructor, datetime alias and unused import lint findings. All were corrected
and rechecked. No failed pytest cases or warnings were reported by the recorded runs. Connection closure
and handshake rejection messages during negative tests were expected. See [all runs](runs.csv).
The tests added five focused checks plus one framed-wire test. No tests were removed.

- Strict regression: **436 passed in 88.21 s**. Coverage: **436 passed in 96.28 s**.
  1,983 of 2,151 statements executed, 168 missed, 92.19% overall. This is statement coverage.
- modules 501/525 (95.43%), network 767/839 (91.42%), ui 715/787 (90.85%).
  The modules target of 80% is exceeded. Server identity rose from the earlier 45% to 82.76%.
  Open htmlcov/index.html locally for line details. [Coverage chart](../../benchmarks/results/phase-c/coverage.png).
- Priority remaining paths include server worker startup failure, capacity exhaustion, GUI exceptional
  callbacks, malformed account replies, cancellation of an outstanding challenge, key-file I/O failures
  and interactive identity setup. No claim of exhaustive scheduling or branch coverage.
- Three 189-case repetitions passed with unraisable, thread and resource warnings treated as errors.
  The data directory's file names, sizes and modification times were unchanged across the sequence.
  A separate 83-case in-process cleanup run found zero new live threads, GC-visible sockets, accounts,
  active tokens or challenges and unchanged data inventory. The focused traffic command passed all eight cases.
- pip check, both dependency manifests in offline dry-run mode, main.py --help, imports, Git whitespace
  checks and the scoped tracked-file scan passed. 84 tracked paths, zero suspect path matches, zero
  private-key blocks and zero matches for the limited GitHub, AWS access ID and API token patterns checked.
  This is not a complete secrets audit. No system capture or actual owner login was performed.

## C9 · Handoff

Run `.\.venv\Scripts\python.exe -m scripts.check_evidence` from the repository root to reconcile
raw timings, calculated rates and speedup, coverage arithmetic, SRS IDs and automated evidence paths.
All 13 images were decoded and checked at 300 dpi. Measurements are machine-specific.

**Ready to enter Phase D after owner direction.** Complete live acceptance, traffic screenshots, team
review and CI before any claim of submission readiness. Retain the current benchmark evidence. Review
the mixed working tree, include untracked Phase B source files explicitly and exclude private artifacts.
The course calls for one member to submit the Word and PDF report and code ZIP by Friday 18 December 2026.

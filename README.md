# Secure Communication Suite

CSE461 Cryptography and Security, Ain Shams University, Fall 2026. Group project, 6 members, due **Friday 18 Dec 2026**.

A Python application that brings together a block cipher (AES), a public-key system (RSA), hashing (SHA-256/HMAC), key management, and authentication. It uses them to protect a client/server service, covering data in transit and at rest.

## Team plan

The full plan, with roles, timeline, task checklists and team rules, is in [docs/team-plan.pdf](docs/team-plan.pdf). An HTML version is in [docs/team-plan.html](docs/team-plan.html).

| # | Role | Module |
| --- | --- | --- |
| 1 | Team lead and network security | Internet Services Security |
| 2 | Block cipher | AES |
| 3 | Public key | RSA |
| 4 | Hashing and testing lead | SHA-256 / HMAC, test suite |
| 5 | Key management | Keystore, distribution, rotation |
| 6 | Authentication and UI | Login, challenge-response, CLI/GUI |

## Phases

| Dates | Phase |
| --- | --- |
| 5–7 Dec | 1. Design and planning |
| 7–10 Dec | 2. Cryptographic modules |
| 10–13 Dec | 3. Key management and authentication |
| 13–16 Dec | 4. Integration and testing |
| 16–18 Dec | Report, slides, submission |

## How we work

- One branch per module. Open a pull request into `main` and get at least one review before merging.
- Module interfaces freeze on 7 Dec.
- Meeting minutes go in [docs/meetings/](docs/meetings/).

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

`main` is protected: nobody pushes to it directly. Every change goes through a pull request.

1. Create a branch from the latest `main`, e.g. `git switch -c block-cipher`.
2. Commit your work, then push it: `git push -u origin block-cipher`.
3. Open a pull request into `main` and fill in the template.
4. To merge, a PR needs all of the following:
   - **CI must pass.** The `tests` check installs `requirements.txt`, runs a lint, and runs `pytest`.
   - **One approving review from another member.** If you push new commits, previous approvals are cleared.
   - **Up to date with `main`.** If `main` has moved on, click **Update branch**, or merge `main` into your branch and fix any conflicts.
   - **All review conversations resolved.**
5. PRs are merged with **squash merge**, and the branch is deleted automatically.

Other rules:

- Module interfaces freeze on 7 Dec.
- Put tests in `tests/test_<module>.py`.
- Meeting minutes go in [docs/meetings/](docs/meetings/).

### Running the tests locally

```bash
python -m venv .venv
# Windows: .venv\Scripts\activate    macOS/Linux: source .venv/bin/activate
pip install -r requirements.txt
pytest
```

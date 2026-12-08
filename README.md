# Secure Communication Suite

CSE461 — Cryptography and Security

Ain Shams University — Faculty of Engineering

Fall 2026

## Project Overview

A modular Python application demonstrating cryptographic techniques and security mechanisms for protecting data in transit and at rest.

## Features

- AES-256-GCM symmetric encryption
- RSA-2048 asymmetric encryption and digital signatures
- SHA-256 hashing and HMAC-SHA256
- Secure key management
- Password-based and RSA challenge-response authentication
- TCP client/server communication
- Replay attack protection
- Command-line interface

## Project Structure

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

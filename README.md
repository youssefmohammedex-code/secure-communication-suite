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

- modules/: Cryptographic and authentication modules
- network/: Client/server communication and security protocol
- ui/: Command-line interface
- tests/: Automated tests
- docs/: Project documentation and screenshots

## Installation

Create a virtual environment:

    python -m venv .venv

Activate the virtual environment on Windows PowerShell:

    .\.venv\Scripts\Activate.ps1

Install dependencies:

    python -m pip install -r requirements.txt

## Running the Development Prototype

Start the server in the first terminal:

    python -m network.server

Start the client in a second terminal:

    python -m network.client

The current networking prototype operates in plaintext on localhost for development and testing purposes only.

Do not transmit sensitive information using this prototype.

## Running Tests

    python -m pytest -v

## Team Responsibilities

| Member | Responsibility |
|---|---|
| Member 1 | Network security, team leadership and integration |
| Member 2 | AES block cipher |
| Member 3 | RSA public-key cryptosystem |
| Member 4 | Hashing, HMAC and testing |
| Member 5 | Key management |
| Member 6 | Authentication and user interface |

## Development Status

The project is currently under development. Cryptographic integration and final security testing are pending completion of the individual modules.

## Disclaimer

This project is intended for educational purposes and is not a production-ready replacement for established security protocols such as TLS.
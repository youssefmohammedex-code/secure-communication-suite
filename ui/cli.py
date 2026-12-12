"""Command-line interface for the Secure Communication Suite.

This is Member 6's user interface. It drives Member 1's SecureClient for the
network side and Member 6's authentication module for login.

Real end-to-end authentication runs on the server once Member 1 wires
SecureClient.authenticate() to the handshake. Until then that method raises
NotImplementedError, so this CLI falls back to validating credentials against
the local in-memory authentication store. The messaging loop works against the
current plaintext development server either way. No password is ever echoed or
logged; getpass hides it at the prompt.
"""

import getpass

from modules import authentication
from network.client import SecureClient

_BANNER = "=" * 50


def _print_banner() -> None:
    print(_BANNER)
    print("SECURE COMMUNICATION SUITE")
    print("Command-Line Interface")
    print(_BANNER)


def _prompt(label: str) -> str:
    try:
        return input(label).strip()
    except EOFError:
        return ""


def _prompt_password(label: str = "Password: ") -> str:
    try:
        return getpass.getpass(label)
    except (EOFError, KeyboardInterrupt):
        print()
        return ""


def register_flow() -> None:
    """Register a new local account."""
    username = _prompt("Choose a username: ")
    if not username:
        print("Registration cancelled.")
        return

    password = _prompt_password("Choose a password: ")
    if not password:
        print("Registration cancelled.")
        return

    confirm = _prompt_password("Confirm password: ")
    if password != confirm:
        print("Passwords did not match. Registration cancelled.")
        return

    if authentication.register_user(username, password):
        print(f"Account '{username}' registered.")
    else:
        print(f"Username '{username}' is already taken.")


def login_flow(client: SecureClient) -> str | None:
    """Authenticate a user and return their session token, or None.

    Tries the server-side SecureClient flow first; if that is not wired up yet
    it falls back to the local authentication module.
    """
    username = _prompt("Username: ")
    if not username:
        return None
    password = _prompt_password()
    if not password:
        return None

    # Preferred path: let the network layer authenticate over the channel.
    try:
        if client.authenticate(username, password):
            print(f"Authenticated as '{username}' (server).")
            return authentication.create_session(username)
        print("Authentication failed.")
        return None
    except NotImplementedError:
        pass  # Server-side auth not integrated yet; use local verification.

    if authentication.is_account_locked(username):
        print("Account is locked after too many failed attempts. Try later.")
        return None

    if authentication.login_user(username, password):
        token = authentication.create_session(username)
        print(f"Authenticated as '{username}' (local).")
        return token

    print("Invalid username or password.")
    return None


def message_loop(client: SecureClient, token: str) -> None:
    """Send messages to the server while the session stays valid."""
    print("\nType a message to send. Type '/quit' to log out.\n")

    while True:
        if not authentication.validate_session(token):
            print("Session expired. Please log in again.")
            return

        message = _prompt("You: ")
        if message == "":
            continue
        if message == "/quit":
            return

        try:
            client.send_message(message)
            response = client.receive_message()
            print(f"Server: {response}")
        except (ConnectionError, OSError, ValueError) as error:
            print(f"[ERROR] {error}")
            return


def _authenticated_menu(client: SecureClient, token: str) -> None:
    message_loop(client, token)
    authentication.destroy_session(token)
    print("Logged out.")


def run(host: str = "127.0.0.1", port: int = 5000) -> None:
    """Run the interactive CLI against the server at host:port."""
    _print_banner()

    client = SecureClient()
    try:
        client.connect(host, port)
    except (ConnectionError, OSError) as error:
        print(f"[ERROR] Could not connect to the server: {error}")
        return

    try:
        while True:
            print("\n1) Register")
            print("2) Login")
            print("3) Exit")
            choice = _prompt("Select an option: ")

            if choice == "1":
                register_flow()
            elif choice == "2":
                token = login_flow(client)
                if token:
                    _authenticated_menu(client, token)
            elif choice in ("3", ""):
                break
            else:
                print("Unknown option.")
    except KeyboardInterrupt:
        print("\nInterrupted.")
    finally:
        client.disconnect()


if __name__ == "__main__":
    run()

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

from modules import authentication, rsa_module
from network.client import SecureClient
from ui import demos

_BANNER = "=" * 50

# RSA private keys held by this client for challenge-response login. They live
# only in memory for the life of the process and are never printed or saved,
# which stands in for the client's own key store.
_client_private_keys: dict[str, bytes] = {}


def _print_banner() -> None:
    print(_BANNER)
    print("SECURE COMMUNICATION SUITE")
    print("Command-Line Interface")
    print(_BANNER)
    print("DEVELOPMENT MODE: network traffic is not encrypted yet.")
    print("Do not use real passwords or sensitive data.")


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


def enroll_key_flow() -> None:
    """Give an existing account an RSA key pair for challenge-response login.

    The user proves they own the account with their password first. The public
    key is bound to the account on the server side; the private key stays here.
    """
    username = _prompt("Username: ")
    if not username:
        return
    password = _prompt_password()
    if not password:
        return

    if not authentication.login_user(username, password):
        print("Invalid username or password.")
        return

    print("Generating a 2048-bit RSA key pair...")
    private_key, public_key = rsa_module.generate_key_pair()
    authentication.set_user_public_key(username, public_key)
    _client_private_keys[username] = private_key
    print(f"RSA key enrolled for '{username}'. The private key stays in memory.")


def challenge_login_flow() -> str | None:
    """Log in by signing a fresh server challenge, with no password sent.

    Returns a session token, or None. Afterwards the same signed response is
    replayed once to show that a used challenge is rejected.
    """
    username = _prompt("Username: ")
    if not username:
        return None

    private_key = _client_private_keys.get(username)
    if private_key is None:
        print("No RSA key for this user on this client. Enroll a key first.")
        return None

    challenge = authentication.generate_challenge()
    print(f"Server challenge: {challenge.hex()[:16]}... (32 random bytes)")
    signature = rsa_module.sign(challenge, private_key)

    if not authentication.authenticate_challenge(username, challenge, signature):
        print("Challenge-response failed.")
        return None

    token = authentication.create_session(username)
    print(f"Authenticated as '{username}' (RSA challenge-response).")

    replay = authentication.authenticate_challenge(username, challenge, signature)
    print(f"Replaying the same response: {'ACCEPTED' if replay else 'rejected'}.")
    return token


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
        print(f"[WARNING] Could not connect to the server: {error}")
        print("Running offline: accounts and demos work, chat does not.")

    try:
        while True:
            print("\n1) Register")
            print("2) Login with password")
            print("3) Enroll RSA key for an account")
            print("4) Login with RSA challenge-response")
            print("5) Cryptography demos")
            print("6) Exit")
            choice = _prompt("Select an option: ")

            try:
                if choice == "1":
                    register_flow()
                elif choice == "2":
                    token = login_flow(client)
                    if token:
                        _authenticated_menu(client, token)
                elif choice == "3":
                    enroll_key_flow()
                elif choice == "4":
                    token = challenge_login_flow()
                    if token:
                        _authenticated_menu(client, token)
                elif choice == "5":
                    demos.run_demo_menu(_prompt)
                elif choice in ("6", ""):
                    break
                else:
                    print("Unknown option.")
            except (ValueError, TypeError) as error:
                print(f"[ERROR] {error}")
    except KeyboardInterrupt:
        print("\nInterrupted.")
    finally:
        client.disconnect()


if __name__ == "__main__":
    run()

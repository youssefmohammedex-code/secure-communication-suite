
"""Persistent RSA identity management for the secure server."""

from getpass import getpass

from Crypto.PublicKey import RSA

from modules import key_management, rsa_module

SERVER_KEY_NAME = "server_identity"


def initialize_identity(password: str) -> tuple[bytes, bytes]:
    """Create a server identity during initial setup only."""

    if not isinstance(password, str) or not password:
        raise ValueError("A non-empty password is required")

    try:
        key_management.load_key(
            SERVER_KEY_NAME,
            password,
        )
    except FileNotFoundError:
        private_key, public_key = (
            rsa_module.generate_key_pair()
        )

        key_management.save_key(
            SERVER_KEY_NAME,
            private_key,
            password,
        )

        return private_key, public_key

    raise FileExistsError(
        "Server identity already exists"
    )


def load_identity(password: str) -> tuple[bytes, bytes]:
    """Load and validate an existing server identity."""

    private_key = key_management.load_key(
        SERVER_KEY_NAME,
        password,
    )

    imported = RSA.import_key(private_key)

    if not imported.has_private():
        raise ValueError("Server private key required")

    if imported.size_in_bits() != 2048:
        raise ValueError("Invalid server RSA key size")

    public_key = imported.publickey().export_key()

    return private_key, public_key


def get_server_fingerprint(public_key: bytes) -> str:
    """Return the server's public key fingerprint."""

    return key_management.get_fingerprint(public_key)


def main():
    """Initialize or inspect the server identity."""

    print("=" * 60)
    print("SECURE COMMUNICATION SUITE")
    print("Server Identity Management")
    print("=" * 60)

    print("1. Initialize a new server identity")
    print("2. Display existing server fingerprint")

    choice = input("Choose an option: ").strip()

    if choice not in {"1", "2"}:
        print("Invalid option")
        return 1

    password = getpass("Keystore password: ")

    try:
        if choice == "1":
            confirmation = getpass("Confirm password: ")

            if password != confirmation:
                print("Passwords do not match")
                return 1

            _, public_key = initialize_identity(password)

            print("Server identity created successfully.")

        else:
            _, public_key = load_identity(password)

            print("Server identity loaded successfully.")

        print()
        print("Trusted server fingerprint:")
        print(get_server_fingerprint(public_key))
        print()
        print("Share this fingerprint through a trusted method.")

        return 0

    except (OSError, ValueError, TypeError) as error:
        print(f"Identity operation failed: {error}")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())

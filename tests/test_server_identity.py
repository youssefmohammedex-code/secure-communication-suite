
"""Tests for persistent RSA server identity management."""

import pytest
from Crypto.PublicKey import RSA

from modules import key_management, rsa_module
from network.server_identity import (
    SERVER_KEY_NAME,
    get_server_fingerprint,
    initialize_identity,
    load_identity,
)

PASSWORD = "Temporary-Test-Password-123"


@pytest.fixture(autouse=True)
def isolated_keystore(monkeypatch, tmp_path):
    """Prevent tests from accessing the real keystore."""

    monkeypatch.setenv(
        "SCS_KEYSTORE_DIR",
        str(tmp_path),
    )

    return tmp_path


def test_initialize_identity():
    private_key, public_key = initialize_identity(
        PASSWORD
    )

    assert RSA.import_key(private_key).has_private()
    assert not RSA.import_key(public_key).has_private()

    assert RSA.import_key(private_key).size_in_bits() == 2048


def test_identity_persists():
    first_private, first_public = initialize_identity(
        PASSWORD
    )

    second_private, second_public = load_identity(
        PASSWORD
    )

    assert first_private == second_private
    assert first_public == second_public


def test_fingerprint_persists():
    _, first_public = initialize_identity(PASSWORD)
    _, second_public = load_identity(PASSWORD)

    assert get_server_fingerprint(
        first_public
    ) == get_server_fingerprint(second_public)


def test_identity_can_decrypt():
    private_key, public_key = initialize_identity(
        PASSWORD
    )

    message = b"Server identity verification"

    ciphertext = rsa_module.encrypt(
        message,
        public_key,
    )

    assert rsa_module.decrypt(
        ciphertext,
        private_key,
    ) == message


def test_wrong_password_rejected():
    initialize_identity(PASSWORD)

    with pytest.raises(ValueError):
        load_identity("Wrong-Password")


def test_duplicate_initialization_rejected():
    initialize_identity(PASSWORD)

    with pytest.raises(FileExistsError):
        initialize_identity(PASSWORD)


def test_missing_identity_rejected():
    with pytest.raises(FileNotFoundError):
        load_identity(PASSWORD)


def test_empty_password_rejected():
    with pytest.raises(ValueError):
        initialize_identity("")


def test_private_key_is_encrypted(isolated_keystore):
    private_key, _ = initialize_identity(PASSWORD)

    path = isolated_keystore / f"{SERVER_KEY_NAME}.json"

    stored_data = path.read_bytes()

    assert private_key not in stored_data
    assert b"BEGIN RSA PRIVATE KEY" not in stored_data
    assert b"BEGIN PRIVATE KEY" not in stored_data


def test_corrupted_identity_not_replaced(
    isolated_keystore,
):
    initialize_identity(PASSWORD)

    path = isolated_keystore / f"{SERVER_KEY_NAME}.json"

    path.write_text("corrupted", encoding="utf-8")

    with pytest.raises(ValueError):
        load_identity(PASSWORD)

    with pytest.raises(ValueError):
        initialize_identity(PASSWORD)

    assert path.read_text(
        encoding="utf-8"
    ) == "corrupted"


def test_symmetric_key_not_accepted_as_identity():
    key_management.save_key(
        SERVER_KEY_NAME,
        key_management.generate_session_key(),
        PASSWORD,
    )

    with pytest.raises(ValueError):
        load_identity(PASSWORD)


def test_public_key_not_accepted_as_private_identity():
    _, public_key = rsa_module.generate_key_pair()

    key_management.save_key(
        SERVER_KEY_NAME,
        public_key,
        PASSWORD,
    )

    with pytest.raises(ValueError):
        load_identity(PASSWORD)

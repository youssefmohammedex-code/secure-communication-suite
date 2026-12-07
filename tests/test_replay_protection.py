
import pytest

from network.replay_protection import ReplayProtection


def test_outgoing_counters():
    protection = ReplayProtection()

    assert protection.next_counter() == 1
    assert protection.next_counter() == 2
    assert protection.next_counter() == 3


def test_valid_incoming_counter():
    protection = ReplayProtection()

    assert protection.validate_counter(1)

    protection.accept_counter(1)

    assert protection.receive_counter == 1


def test_duplicate_counter():
    protection = ReplayProtection()

    protection.accept_counter(1)

    assert not protection.validate_counter(1)


def test_old_counter():
    protection = ReplayProtection()

    protection.accept_counter(1)
    protection.accept_counter(2)

    assert not protection.validate_counter(1)


def test_out_of_order_counter():
    protection = ReplayProtection()

    assert not protection.validate_counter(5)


def test_invalid_counter():
    protection = ReplayProtection()

    assert not protection.validate_counter(0)
    assert not protection.validate_counter(-1)
    assert not protection.validate_counter("1")
    assert not protection.validate_counter(True)


def test_rejected_counter_raises_error():
    protection = ReplayProtection()

    protection.accept_counter(1)

    with pytest.raises(ValueError):
        protection.accept_counter(1)


def test_validation_does_not_update_counter():
    protection = ReplayProtection()

    assert protection.validate_counter(1)
    assert protection.receive_counter == 0


def test_independent_connections():
    first = ReplayProtection()
    second = ReplayProtection()

    first.accept_counter(1)

    assert first.receive_counter == 1
    assert second.receive_counter == 0

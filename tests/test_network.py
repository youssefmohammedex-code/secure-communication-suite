
import socket
import struct

import pytest

from network.protocol import (
    send_packet,
    receive_packet,
    receive_exact,
    MAX_PACKET_SIZE
)


def test_packet_round_trip():

    sender, receiver = socket.socketpair()

    try:
        packet = {
            "type": "message",
            "message": "Hello Server"
        }

        send_packet(sender, packet)

        received = receive_packet(receiver)

        assert received == packet

    finally:
        sender.close()
        receiver.close()


def test_multiple_packets():

    sender, receiver = socket.socketpair()

    try:
        packet1 = {"message": "First"}
        packet2 = {"message": "Second"}

        send_packet(sender, packet1)
        send_packet(sender, packet2)

        assert receive_packet(receiver) == packet1
        assert receive_packet(receiver) == packet2

    finally:
        sender.close()
        receiver.close()


def test_unicode_message():

    sender, receiver = socket.socketpair()

    try:
        packet = {"message": "مرحبا"}

        send_packet(sender, packet)

        assert receive_packet(receiver) == packet

    finally:
        sender.close()
        receiver.close()


def test_connection_closed():

    sender, receiver = socket.socketpair()

    try:
        sender.close()

        with pytest.raises(ConnectionError):
            receive_exact(receiver, 4)

    finally:
        receiver.close()


def test_invalid_packet_size():

    sender, receiver = socket.socketpair()

    try:
        sender.sendall(
            struct.pack("!I", MAX_PACKET_SIZE + 1)
        )

        with pytest.raises(ValueError):
            receive_packet(receiver)

    finally:
        sender.close()
        receiver.close()


def test_invalid_packet_type():

    sender, receiver = socket.socketpair()

    try:
        send_packet(sender, ["not", "a", "dictionary"])

        with pytest.raises(ValueError):
            receive_packet(receiver)

    finally:
        sender.close()
        receiver.close()

def test_send_oversized_packet():

    sender, receiver = socket.socketpair()

    try:
        packet = {
            "message": "A" * MAX_PACKET_SIZE
        }

        with pytest.raises(ValueError):
            send_packet(sender, packet)

    finally:
        sender.close()
        receiver.close()
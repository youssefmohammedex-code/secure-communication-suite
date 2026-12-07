
import json
import struct

MAX_PACKET_SIZE = 1024 * 1024  # 1 MB


def receive_exact(sock, size):
    """Receive exactly the requested number of bytes."""
    data = bytearray()

    while len(data) < size:
        chunk = sock.recv(size - len(data))

        if not chunk:
            raise ConnectionError("Connection closed")

        data.extend(chunk)

    return bytes(data)


def send_packet(sock, packet):
    """Convert a dictionary to JSON and send it."""

    encoded_packet = json.dumps(
        packet,
        sort_keys=True,
        separators=(",", ":")
    ).encode("utf-8")

    if len(encoded_packet) > MAX_PACKET_SIZE:
        raise ValueError("Packet is too large")

    header = struct.pack("!I", len(encoded_packet))

    sock.sendall(header + encoded_packet)


def receive_packet(sock):
    """Receive and decode a length-prefixed JSON packet."""

    header = receive_exact(sock, 4)

    packet_size = struct.unpack("!I", header)[0]

    if packet_size == 0 or packet_size > MAX_PACKET_SIZE:
        raise ValueError("Invalid packet size")

    encoded_packet = receive_exact(sock, packet_size)

    packet = json.loads(encoded_packet.decode("utf-8"))

    if not isinstance(packet, dict):
        raise ValueError("Packet must be a dictionary")

    return packet

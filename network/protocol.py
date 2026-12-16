
import json
import struct
from time import monotonic

MAX_PACKET_SIZE = 1024 * 1024  # 1 MB


def decode_object(text):
    """Reject ambiguous duplicate keys, including nested packet fields."""
    def unique(pairs):
        result = dict(pairs)
        if len(result) != len(pairs):
            raise ValueError("Duplicate JSON field")
        return result

    try:
        return json.loads(text, object_pairs_hook=unique)
    except RecursionError as error:
        raise ValueError("Excessive JSON nesting") from error


def receive_exact(sock, size, *, deadline=None):
    """Receive exactly the requested number of bytes."""
    data = bytearray()

    while len(data) < size:
        if deadline is not None:
            remaining = deadline - monotonic()
            if remaining <= 0:
                raise TimeoutError("Packet deadline exceeded")
            sock.settimeout(remaining)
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

    # A single time budget covers both the header and all payload fragments.
    timeout = sock.gettimeout()
    deadline = monotonic() + timeout if timeout else None
    try:
        header = receive_exact(sock, 4, deadline=deadline)
        packet_size = struct.unpack("!I", header)[0]
        if packet_size == 0 or packet_size > MAX_PACKET_SIZE:
            raise ValueError("Invalid packet size")
        encoded_packet = receive_exact(sock, packet_size, deadline=deadline)
    finally:
        if deadline is not None and sock.fileno() >= 0:
            sock.settimeout(timeout)

    packet = decode_object(encoded_packet.decode("utf-8"))

    if not isinstance(packet, dict):
        raise ValueError("Packet must be a dictionary")

    return packet

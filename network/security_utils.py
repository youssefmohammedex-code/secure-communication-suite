
import base64
import binascii
import json


def encode_bytes(data: bytes) -> str:
    """Convert bytes into a Base64 string."""

    if not isinstance(data, bytes):
        raise TypeError("Expected bytes")

    return base64.b64encode(data).decode("ascii")


def decode_bytes(data: str) -> bytes:
    """Convert a Base64 string back into bytes."""

    if not isinstance(data, str):
        raise TypeError("Expected a Base64 string")

    try:
        return base64.b64decode(data, validate=True)

    except (ValueError, binascii.Error) as error:
        raise ValueError("Invalid Base64 data") from error


def canonical_json(packet: dict) -> bytes:
    """Serialize a packet consistently for authentication."""

    if not isinstance(packet, dict):
        raise TypeError("Expected a dictionary")

    return json.dumps(
        packet,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False
    ).encode("utf-8")


def get_authenticated_data(packet: dict) -> bytes:
    """Return the packet fields covered by the HMAC."""

    authenticated_fields = {
        key: value
        for key, value in packet.items()
        if key != "hmac"
    }

    return canonical_json(authenticated_fields)


"""Encrypted multi-client TCP server."""

import json
import socket
import threading
from contextlib import contextmanager, suppress
from getpass import getpass

from network.accounts import FIELDS, ConnectionAccount
from network.handshake import HandshakeError, server_handshake
from network.protocol import decode_object
from network.secure_channel import SecureChannelError
from network.server_identity import (
    get_server_fingerprint,
    load_identity,
)

HOST = "127.0.0.1"
PORT = 5000

CLIENT_TIMEOUT = 300.0
ACCEPT_POLL_SECONDS = 0.1
MAX_CLIENTS = 20
MAX_APPLICATION_PACKET_BYTES = 64 * 1024
MAX_MESSAGE_BYTES = 16 * 1024


def send_application_packet(channel, packet):
    """Send an encrypted application packet."""

    serialized = json.dumps(
        packet,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
        allow_nan=False,
    )

    channel.send(serialized)


def receive_application_packet(channel):
    """Receive and validate an encrypted application packet."""

    serialized = channel.receive()

    if len(serialized.encode("utf-8")) > MAX_APPLICATION_PACKET_BYTES:
        raise ValueError("Application packet too large")

    packet = decode_object(serialized)

    if not isinstance(packet, dict):
        raise TypeError("Invalid application packet")

    if not isinstance(packet.get("type"), str):
        raise TypeError("Invalid application packet type")

    return packet


def send_error(channel, message):
    """Send an encrypted application error."""

    send_application_packet(
        channel,
        {
            "type": "error",
            "message": message,
        },
    )


def handle_client(
    client_socket,
    client_address,
    private_key,
    public_key,
):
    """Handle one authenticated encrypted transport connection."""

    account = ConnectionAccount()
    print(f"[CONNECTED] {client_address}")

    try:
        client_socket.settimeout(CLIENT_TIMEOUT)

        # Establish an encrypted channel before accepting messages.
        channel = server_handshake(
            client_socket,
            private_key,
            public_key,
        )

        print(f"[HANDSHAKE SUCCESS] {client_address}")

        # This welcome also confirms that the server accepted
        # the client's handshake confirmation.
        send_application_packet(
            channel,
            {
                "type": "welcome",
                "message": "Secure connection established",
            },
        )

        while True:
            packet = receive_application_packet(channel)

            packet_type = packet["type"]

            if packet_type in FIELDS:
                kind, message = account.handle(packet)
                del packet  # Release credential fields before blocking on the next read.
                send_application_packet(channel, {"type": kind, "message": message})
                continue

            if packet_type == "disconnect":
                if set(packet) != {"type"}:
                    send_error(
                        channel,
                        "Invalid disconnect request",
                    )
                    continue

                send_application_packet(
                    channel,
                    {
                        "type": "goodbye",
                        "message": "Secure connection closed",
                    },
                )

                print(f"[DISCONNECT] {client_address}")

                break

            if packet_type == "message":
                if set(packet) != {"type", "message"}:
                    send_error(
                        channel,
                        "Invalid message fields",
                    )
                    continue

                message = packet["message"]

                if not isinstance(message, str):
                    send_error(
                        channel,
                        "Message must be a string",
                    )
                    continue

                if len(message.encode("utf-8")) > MAX_MESSAGE_BYTES:
                    send_error(
                        channel,
                        "Message is too large",
                    )
                    continue

                if not account.active():
                    send_error(channel, "Authentication required")
                    continue

                # Never print decrypted application messages.
                print(f"[SECURE MESSAGE] {client_address}")

                send_application_packet(
                    channel,
                    {
                        "type": "response",
                        "message": f"Server received: {message}",
                    },
                )

            else:
                send_error(
                    channel,
                    "Unknown application packet type",
                )

    except HandshakeError:
        print(f"[HANDSHAKE REJECTED] {client_address}")

    except SecureChannelError:
        print(f"[SECURITY REJECTION] {client_address}")

    except ConnectionError:
        print(f"[CONNECTION CLOSED] {client_address}")

    except TimeoutError:
        print(f"[TIMEOUT] {client_address}")

    except (OSError, ValueError, TypeError, RecursionError):
        print(f"[INVALID CONNECTION] {client_address}")

    finally:
        account.close()
        client_socket.close()

        print(f"[CLOSED] {client_address}")


def _client_worker(
    client_socket,
    client_address,
    private_key,
    public_key,
    client_slots,
):
    """Handle a connection and release its concurrency slot."""

    try:
        handle_client(
            client_socket,
            client_address,
            private_key,
            public_key,
        )

    finally:
        client_slots.release()


@contextmanager
def _workers():
    """Stop in-flight socket work before the server returns."""
    workers = {}
    try:
        yield workers
    finally:
        for connection in workers.values():
            with suppress(OSError):
                connection.shutdown(socket.SHUT_RDWR)
        for worker in workers:
            if worker.ident is not None:
                worker.join()


def start_server(
    host=HOST,
    port=PORT,
    password=None,
    *,
    ready=None,
    stop_event=None,
):
    """Load the persistent identity and start the server."""

    if password is None:
        password = getpass("Server keystore password: ")

    try:
        private_key, public_key = load_identity(password)

    except (OSError, ValueError, TypeError):
        print("[ERROR] Unable to load server identity.")
        print("Check the keystore password and identity.")
        print("No replacement identity was generated.")

        return 1

    del password

    fingerprint = get_server_fingerprint(public_key)

    client_slots = threading.BoundedSemaphore(MAX_CLIENTS)

    try:
        with _workers() as workers, socket.socket(
            socket.AF_INET,
            socket.SOCK_STREAM,
        ) as server_socket:

            server_socket.setsockopt(
                socket.SOL_SOCKET,
                socket.SO_REUSEADDR,
                1,
            )

            server_socket.bind((host, port))
            server_socket.listen(MAX_CLIENTS)

            actual_port = server_socket.getsockname()[1]

            print("=" * 65)
            print("SECURE COMMUNICATION SUITE")
            print("Encrypted Development Server")
            print("User authentication: required for chat")
            print("=" * 65)

            print(f"[SERVER] Listening on {host}:{actual_port}")

            print("[SERVER] Trusted fingerprint:")
            print(fingerprint)

            print("[SERVER] RSA-2048 OAEP")
            print("[SERVER] AES-256-GCM")
            print("[SERVER] HMAC-SHA256")
            print("[SERVER] Replay protection enabled")

            print(f"[SERVER] Maximum clients: {MAX_CLIENTS}")

            print("[SERVER] Waiting for secure clients...")

            # Always poll: a blocking accept() cannot be interrupted by
            # Ctrl+C on Windows, so the console server would only stop
            # when the next client connected.
            server_socket.settimeout(ACCEPT_POLL_SECONDS)
            if ready is not None:
                ready(actual_port)

            while stop_event is None or not stop_event.is_set():
                try:
                    client_socket, client_address = server_socket.accept()
                except TimeoutError:
                    continue
                except KeyboardInterrupt:
                    # Report at once; open sessions still close cleanly
                    # when the workers are joined on the way out.
                    print("\n[SERVER] Shutting down...")
                    open_sessions = sum(
                        worker.is_alive() for worker in workers
                    )
                    if open_sessions:
                        print(
                            f"[SERVER] Waiting for {open_sessions} open "
                            "session(s) to end (next message or idle "
                            "timeout)."
                        )
                    return 0
                for worker in list(workers):
                    if not worker.is_alive():
                        del workers[worker]

                if not client_slots.acquire(blocking=False):
                    print(f"[SERVER BUSY] {client_address}")

                    client_socket.close()

                    continue

                client_thread = threading.Thread(
                    target=_client_worker,
                    args=(
                        client_socket,
                        client_address,
                        private_key,
                        public_key,
                        client_slots,
                    ),
                    daemon=True,
                )

                try:
                    workers[client_thread] = client_socket
                    client_thread.start()

                except RuntimeError:
                    client_socket.close()
                    client_slots.release()

                    print("[ERROR] Unable to start client worker")

        return 0

    except KeyboardInterrupt:
        print("\n[SERVER] Shutting down...")

        return 0

    except OSError:
        print("[ERROR] Unable to start or operate server.")

        return 1


if __name__ == "__main__":
    raise SystemExit(start_server())

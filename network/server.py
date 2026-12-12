
import socket
import threading

from network.protocol import send_packet, receive_packet


HOST = "127.0.0.1"
PORT = 5000


def handle_client(client_socket, client_address):
    """Handle communication with one connected client."""

    print(f"[CONNECTED] {client_address}")

    try:
        client_socket.settimeout(300)

        send_packet(client_socket, {
            "type": "welcome",
            "message": "Connected to the server"
        })

        while True:
            packet = receive_packet(client_socket)

            packet_type = packet.get("type")

            if packet_type == "disconnect":
                print(f"[DISCONNECT] {client_address}")
                break

            if packet_type == "message":
                message = packet.get("message", "")

                if not isinstance(message, str):
                    raise ValueError("Invalid message")

                print(f"[CLIENT {client_address}] {message}")

                send_packet(client_socket, {
                    "type": "response",
                    "message": f"Server received: {message}"
                })

            else:
                send_packet(client_socket, {
                    "type": "error",
                    "message": "Unknown packet type"
                })

    except (ConnectionError, OSError, ValueError) as error:
        print(f"[ERROR] {client_address}: {error}")

    finally:
        client_socket.close()
        print(f"[CLOSED] {client_address}")


def start_server():
    """Start the TCP server."""

    server_socket = socket.socket(
        socket.AF_INET,
        socket.SOCK_STREAM
    )

    server_socket.setsockopt(
        socket.SOL_SOCKET,
        socket.SO_REUSEADDR,
        1
    )

    server_socket.bind((HOST, PORT))
    server_socket.listen(10)

    print("=" * 50)
    print("SECURE COMMUNICATION SUITE")
    print("Development Server - Plaintext Mode")
    print("=" * 50)
    print(f"[SERVER] Listening on {HOST}:{PORT}")
    print("[SERVER] Waiting for clients...")

    try:
        while True:
            client_socket, client_address = server_socket.accept()

            client_thread = threading.Thread(
                target=handle_client,
                args=(client_socket, client_address),
                daemon=True
            )

            client_thread.start()

    except KeyboardInterrupt:
        print("\n[SERVER] Shutting down...")

    finally:
        server_socket.close()


if __name__ == "__main__":
    start_server()

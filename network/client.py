
import socket

from network.protocol import send_packet, receive_packet


class SecureClient:

    def __init__(self):
        self.sock = None
        self.connected = False

    def connect(self, host="127.0.0.1", port=5000):
        """Connect to the server."""

        self.sock = socket.socket(
            socket.AF_INET,
            socket.SOCK_STREAM
        )

        self.sock.settimeout(300)

        try:
            self.sock.connect((host, port))

            welcome = receive_packet(self.sock)

            self.connected = True

            print("[CLIENT] Connected successfully")
            print("[SERVER]", welcome.get("message"))

            return True

        except Exception:
            self.sock.close()
            self.sock = None
            self.connected = False
            raise

    def authenticate(self, username, password):
        """Authentication will be integrated later."""

        raise NotImplementedError(
            "Authentication is not implemented yet"
        )

    def send_message(self, message):
        """Send a message to the server."""

        if not self.connected:
            raise ConnectionError("Client is not connected")

        send_packet(self.sock, {
            "type": "message",
            "message": message
        })

    def receive_message(self):
        """Receive a response from the server."""

        if not self.connected:
            raise ConnectionError("Client is not connected")

        packet = receive_packet(self.sock)

        return packet.get("message", "")

    def disconnect(self):
        """Close the server connection."""

        if self.sock is not None:

            try:
                if self.connected:
                    send_packet(self.sock, {
                        "type": "disconnect"
                    })

            except OSError:
                pass

            finally:
                self.sock.close()
                self.sock = None

        self.connected = False

        print("[CLIENT] Disconnected")


def main():

    client = SecureClient()

    print("=" * 50)
    print("SECURE COMMUNICATION SUITE")
    print("Development Client - Plaintext Mode")
    print("=" * 50)

    try:
        client.connect()

        print("\nType a message to send to the server.")
        print("Type 'exit' to disconnect.\n")

        while True:

            message = input("You: ")

            if message.lower() == "exit":
                break

            client.send_message(message)

            response = client.receive_message()

            print(f"Server: {response}")

    except (ConnectionError, OSError, ValueError) as error:
        print(f"[ERROR] {error}")

    except KeyboardInterrupt:
        print("\n[CLIENT] Closing...")

    finally:
        client.disconnect()


if __name__ == "__main__":
    main()

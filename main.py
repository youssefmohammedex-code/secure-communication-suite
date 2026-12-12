"""Entry point for the Secure Communication Suite client.

Run the server with `python -m network.server`, then start this CLI:

    python main.py [host] [port]
"""

import sys

from ui.cli import run


def main() -> None:
    host = sys.argv[1] if len(sys.argv) > 1 else "127.0.0.1"
    port = int(sys.argv[2]) if len(sys.argv) > 2 else 5000
    run(host, port)


if __name__ == "__main__":
    main()

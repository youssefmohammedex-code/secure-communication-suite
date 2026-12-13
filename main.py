"""Entry point for the Secure Communication Suite client.

Run the server with `python -m network.server`, then start the client:

    python main.py [host] [port]          graphical interface (default)
    python main.py [host] [port] --cli    text menu
"""

import argparse


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description="Secure Communication Suite")
    parser.add_argument("host", nargs="?", default="127.0.0.1")
    parser.add_argument("port", nargs="?", type=int, default=5000)
    parser.add_argument(
        "--cli", action="store_true", help="use the text menu instead of the window"
    )
    args = parser.parse_args(argv)

    if not args.cli:
        try:
            from ui.gui import run as run_gui
        except ImportError:
            print("The graphical interface needs tkinter; using the text menu.")
        else:
            run_gui(args.host, args.port)
            return

    from ui.cli import run as run_cli

    run_cli(args.host, args.port)


if __name__ == "__main__":
    main()

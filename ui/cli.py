"""Text interface to the verified server and standalone demos."""

import getpass
import os

from ui import demos
from ui.session import Controller


def _prompt(label):
    try:
        return input(label).strip()
    except EOFError:
        return ""


def _prompt_password(label="Password: "):
    return getpass.getpass(label)


def register_flow(controller):
    username = _prompt("Username: ")
    result = controller.register(username, _prompt_password(), _prompt_password("Repeat: "))
    print(result.message)
    return result.ok


def login_flow(controller):
    result = controller.login_password(_prompt("Username: "), _prompt_password())
    print(result.message)
    return result.ok


def enroll_key_flow(controller):
    result = controller.enroll_key(_prompt("Username: "), _prompt_password())
    print(result.message)
    return result.ok


def challenge_login_flow(controller):
    result = controller.login_challenge(_prompt("Username: "))
    print(result.message)
    return result.ok


def message_loop(controller):
    print("Encrypted chat. Type /quit to log out.")
    while controller.logged_in:
        message = _prompt("You: ")
        if message in ("", "/quit"):
            print(controller.logout().message)
            return
        result = controller.send(message)
        print("Server:" if result.ok else "[ERROR]", result.message)
    print("Session ended. Sign in again.")


def connect(controller):
    controller.fingerprint = os.getenv("SCS_SERVER_FINGERPRINT") or _prompt(
        "Trusted fingerprint from the server operator (blank for offline demos): "
    )
    result = controller.connect()
    print(result.message)
    if not result.ok:
        print("Running offline. Only standalone demos are available.")


def run(host="127.0.0.1", port=5000):
    print("SECURE COMMUNICATION SUITE | Academic demo")
    controller = Controller(host=host, port=port)
    actions = {"1": register_flow, "2": login_flow,
               "3": enroll_key_flow, "4": challenge_login_flow}
    try:
        connect(controller)
        while True:
            print("Verified connection" if controller.connected else "Disconnected")
            print("1) Register   2) Password login   3) Enroll RSA key   4) RSA login")
            print("5) Standalone demos   6) Exit   7) Reconnect   8) Disconnect")
            choice = _prompt("Select an option: ")
            if choice in ("6", ""):
                break
            if choice == "5":
                demos.run_demo_menu(_prompt)
            elif choice == "7":
                connect(controller)
            elif choice == "8":
                print(controller.disconnect().message)
            elif choice not in actions:
                print("Unknown option.")
            elif not controller.connected:
                print("Connect first with option 7.")
            elif actions[choice](controller) and controller.logged_in:
                message_loop(controller)
    except (EOFError, KeyboardInterrupt):
        print("Interrupted.")
    finally:
        controller.disconnect()


if __name__ == "__main__":
    run()

"""In-process account endpoint for scripted UI tests only."""

from network.accounts import ConnectionAccount
from network.client import SecureClient


class FakeClient(SecureClient):
    def __init__(self, connected=True, fail_connect=False):
        super().__init__()
        self.connected = connected
        self.fail_connect = fail_connect
        self.sent = []
        self.account = ConnectionAccount()

    def connect(self, host, port, fingerprint=None):
        if self.fail_connect:
            raise ConnectionRefusedError("refused")
        self.connected = True
        self.trusted_server_fingerprint = fingerprint

    def disconnect(self):
        self.account.close()
        self._close()

    def _require_connection(self):
        if not self.connected:
            raise ConnectionError

    def _send_packet(self, packet):
        if packet["type"] == "message":
            if not self.account.active():
                self.reply = "error", "Authentication required"
            else:
                self.sent.append(packet["message"])
                self.reply = "response", "Server received: " + self.sent[-1]
        else:
            self.reply = self.account.handle(packet)

    def _receive_packet(self):
        kind, value = self.reply
        return {"type": kind, "message": value}

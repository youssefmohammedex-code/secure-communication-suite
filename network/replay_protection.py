
class ReplayProtection:
    """Maintain independent sending and receiving counters."""

    def __init__(self):
        self.send_counter = 0
        self.receive_counter = 0

    def next_counter(self):
        """Generate the next outgoing message counter."""

        self.send_counter += 1
        return self.send_counter

    def validate_counter(self, counter):
        """Check whether an incoming counter is acceptable."""

        if type(counter) is not int:
            return False

        if counter <= 0:
            return False

        return counter == self.receive_counter + 1

    def accept_counter(self, counter):
        """Accept a counter after successful message verification."""

        if not self.validate_counter(counter):
            raise ValueError(
                "Replay attack or invalid message counter detected"
            )

        self.receive_counter = counter

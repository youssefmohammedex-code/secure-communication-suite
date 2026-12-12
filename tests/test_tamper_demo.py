"""Run the tamper-detection demo as a test so it can't silently break."""

import os

from network.replay_protection import ReplayProtection
from scripts import tamper_demo


def test_demo_detects_all_tampering(capsys):
    assert tamper_demo.main() == 0
    output = capsys.readouterr().out
    assert "FAIL" not in output
    assert "All tampering was detected" in output


def test_demo_reports_unexpected_outcome(capsys):
    tamper_demo._failures.clear()
    tamper_demo._report("forced mismatch", accepted=True, expected=False)
    assert tamper_demo._failures == ["forced mismatch"]
    assert "FAIL" in capsys.readouterr().out
    tamper_demo._failures.clear()


def test_receive_rejects_bad_base64_hmac():
    key = os.urandom(32)
    packet = tamper_demo.make_packet(1, key)
    packet["hmac"] = "not base64!!"
    assert tamper_demo.receive(packet, key, ReplayProtection()) is False

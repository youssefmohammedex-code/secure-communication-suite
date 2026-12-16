"""Repeat integration gates and compare live resources within the test process."""

import gc
import socket
import threading
from pathlib import Path

import pytest

from modules import authentication


def snapshot():
    gc.collect()
    return (
        {id(t) for t in threading.enumerate()},
        {
            id(s)
            for s in gc.get_objects()
            if isinstance(s, socket.socket) and s.fileno() >= 0
        },
        {
            f: (f.stat().st_size, f.stat().st_mtime_ns)
            for f in Path("data").rglob("*")
            if f.is_file()
        },
    )


def main():
    before = snapshot()
    result = pytest.main(
        [
            "-q",
            "tests/test_phase_b.py",
            "tests/test_phase_c.py",
            "tests/test_secure_server.py",
            "tests/test_secure_client.py",
            "-W",
            "error::pytest.PytestUnraisableExceptionWarning",
            "-W",
            "error::pytest.PytestUnhandledThreadExceptionWarning",
            "-W",
            "error::ResourceWarning",
        ]
    )
    after = snapshot()
    store = authentication._store
    counts = {
        "new_live_threads": len(after[0] - before[0]),
        "new_live_socket_objects": len(after[1] - before[1]),
        "changed_data_inventory": int(before[2] != after[2]),
        "accounts": len(store.accounts),
        "sessions": len(store.sessions),
        "challenges": len(store.challenges),
    }
    print(counts)
    return int(result) or int(any(counts.values()))


if __name__ == "__main__":
    raise SystemExit(main())

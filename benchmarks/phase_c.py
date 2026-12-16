"""Measure isolated project operations. Run as python -m benchmarks.phase_c."""

import csv
import io
import json
import os
import platform
import secrets
import statistics
import subprocess
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, redirect_stdout
from datetime import UTC, datetime
from functools import partial
from importlib.metadata import version
from pathlib import Path
from queue import Queue

from benchmarks import bench_aes, bench_hashing, bench_rsa
from modules import aes_module as aes
from modules import authentication as auth
from modules import key_management as km
from modules import rsa_module as rsa
from network.client import SecureClient
from network.server import start_server
from network.server_identity import get_server_fingerprint, initialize_identity

OUT = Path(__file__).parent / "results" / "phase-c"
SIZES = [64, 1024, 16384, 262144, 1048576, 10485760]
REPEATS = 7
TARGET = 0.045
MIB = 1024**2


def write(name, rows):
    with (OUT / name).open("w", encoding="utf-8", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)


class Measurements:
    def __init__(self):
        self.samples = []
        self.summary = []

    def add(self, name, size, func, workers=1, units=1, once=False):
        if once:
            func()
            loops, times = 1, []
            for _ in range(REPEATS):
                start = time.perf_counter()
                func()
                times.append(time.perf_counter() - start)
        else:
            loops, times = bench_hashing.time_operation(func, REPEATS, TARGET)
        self.record(name, size, workers, units, loops, times)

    def record(self, name, size, workers, units, loops, times):
        case = {
            "operation": name,
            "bytes_per_unit": size,
            "workers": workers,
            "units_per_call": units,
            "loops": loops,
        }
        for index, seconds in enumerate(times, 1):
            self.samples.append(
                dict(
                    **case,
                    sample=index,
                    elapsed_s=seconds * loops,
                    ms_per_call=seconds * 1000,
                )
            )
        median = statistics.median(times)
        speedup = ""
        if name == "parallel":
            baseline = next(
                r
                for r in self.summary
                if r["operation"] == "sequential" and r["bytes_per_unit"] == size
            )
            speedup = baseline["median_ms"] / (median * 1000)
        self.summary.append(
            dict(
                **case,
                repeats=len(times),
                mean_ms=statistics.mean(times) * 1000,
                median_ms=median * 1000,
                stdev_ms=statistics.stdev(times) * 1000,
                units_s=units / median,
                MiB_s=size * units / MIB / median if size else "",
                speedup=speedup,
            )
        )


def primitives(m, folder):
    secret = secrets.token_hex(24)
    key = km.generate_session_key()
    m.add("generate_key_pair", 0, rsa.generate_key_pair, once=True)
    private, public = rsa.generate_key_pair()
    for name, size, fn in bench_rsa.build_cases(private, public):
        m.add("rsa_" + name, size, fn)
    plain, sealed, restored = [folder / f for f in ("plain", "sealed", "restored")]
    for size in SIZES:
        cases, data = bench_hashing.build_cases(size, key, plain)
        plain.write_bytes(data)
        for name, implementation, fn in cases:
            if implementation == "hashing_module":
                m.add(name, size, fn)
        encrypted = aes.encrypt(data, key)
        hybrid = rsa.hybrid_encrypt(data, public)
        m.add("aes_encrypt", size, partial(aes.encrypt, data, key))
        m.add("aes_decrypt", size, partial(aes.decrypt, encrypted, key))
        m.add("hybrid_encrypt", size, partial(rsa.hybrid_encrypt, data, public))
        m.add("hybrid_decrypt", size, partial(rsa.hybrid_decrypt, hybrid, private))
        m.add("file_encrypt", size, partial(aes.encrypt_file, plain, sealed, key))
        m.add("file_decrypt", size, partial(aes.decrypt_file, sealed, restored, key))
        assert (
            restored.read_bytes() == data
            and rsa.hybrid_decrypt(hybrid, private) == data
        )
        if size <= MIB:
            batch = [os.urandom(size) for _ in range(8)]
            m.add(
                "sequential", size, partial(bench_aes.direct_batch, batch, key), units=8
            )
            for count in (2, 4):
                with ThreadPoolExecutor(max_workers=count) as pool:
                    encrypt = partial(aes.encrypt, key=key)

                    def parallel(executor=pool, op=encrypt, records=batch):
                        return list(executor.map(op, records))

                    assert [aes.decrypt(p, key) for p in parallel()] == batch
                    m.add("parallel", size, parallel, count, 8)
    m.add("key_save", 0, partial(km.save_key, "benchmark", key, secret), once=True)
    m.add("key_load", 0, partial(km.load_key, "benchmark", secret), once=True)
    m.add("key_rotate", 0, partial(km.rotate_key, "benchmark", secret), once=True)
    auth.register_user("local", secret)
    m.add("password_check", 0, partial(auth.login_user, "local", secret), once=True)


def exchange(client, text):
    client.send_message(text)
    if client.receive_message() != "Server received: " + text:
        raise RuntimeError("Invalid echo")


def burst(pool, clients, text):
    def send(client):
        for _ in range(12):
            exchange(client, text)

    list(pool.map(send, clients))


def network(m):
    password = secrets.token_hex(24)
    _, public = initialize_identity(password)
    pin = get_server_fingerprint(public)
    stop, ready = threading.Event(), Queue()
    # Context-local temporary keystore must also apply to the listener thread.
    with ThreadPoolExecutor(max_workers=1) as listener, redirect_stdout(io.StringIO()):
        from contextvars import copy_context

        task = listener.submit(
            copy_context().run,
            start_server,
            "127.0.0.1",
            0,
            password,
            ready=ready.put,
            stop_event=stop,
        )
        try:
            port = ready.get(timeout=15)
            times = []
            for i in range(REPEATS + 1):
                client = SecureClient(pin)
                try:
                    start = time.perf_counter()
                    client.connect("127.0.0.1", port)
                    elapsed = time.perf_counter() - start
                    if i:
                        times.append(elapsed)
                finally:
                    client.disconnect()
            m.record("connect", 0, 1, 1, 1, times)
            with ExitStack() as stack:
                clients = []
                for i in range(8):
                    c = SecureClient(pin)
                    stack.callback(c.disconnect)
                    c.connect("127.0.0.1", port)
                    user = f"temporary{i}"
                    if not c.register(user, password) or not c.authenticate(
                        user, password
                    ):
                        raise RuntimeError("Benchmark authentication failed")
                    clients.append(c)
                for size in (64, 256, 1024, 4096, 8192, 16384):
                    m.add("echo", size, partial(exchange, clients[0], "x" * size))
                for n in (1, 2, 4, 8):
                    with ThreadPoolExecutor(max_workers=n) as pool:
                        m.add(
                            "multi_echo",
                            1024,
                            partial(burst, pool, clients[:n], "x" * 1024),
                            n,
                            12 * n,
                        )
        finally:
            stop.set()
            assert task.result(timeout=15) == 0
    assert not auth._store.sessions and not auth._store.challenges


def main():
    OUT.mkdir(parents=True, exist_ok=True)
    info = {
        "utc": datetime.now(UTC).isoformat(),
        "os": platform.platform(),
        "cpu": platform.processor(),
        "logical": os.cpu_count(),
        "python": platform.python_version(),
        "packages": {
            p: version(p)
            for p in (
                "pycryptodome",
                "matplotlib",
                "numpy",
                "pytest",
                "pytest-cov",
                "coverage",
                "ruff",
            )
        },
    }
    if os.name == "nt":
        cmd = (
            "$c=Get-CimInstance Win32_Processor; $o=Get-CimInstance Win32_OperatingSystem; "
            "@{cpu=$c.Name;cores=$c.NumberOfCores;os=$o.Caption;ram_KiB=$o.TotalVisibleMemorySize}"
            "|ConvertTo-Json -Compress"
        )
        info["hardware"] = json.loads(
            subprocess.check_output(
                ["powershell", "-NoProfile", "-Command", cmd], text=True
            )
        )
    m = Measurements()
    start = time.perf_counter()
    with km.temporary_keystore(), tempfile.TemporaryDirectory() as folder:
        try:
            primitives(m, Path(folder))
            network(m)
        finally:
            auth.reset_state()
    info["duration_s"] = time.perf_counter() - start
    write("samples.csv", m.samples)
    write("summary.csv", m.summary)
    (OUT / "environment.json").write_text(json.dumps(info, indent=2), encoding="utf-8")
    print(len(m.summary), "cases,", len(m.samples), "samples")


if __name__ == "__main__":
    main()

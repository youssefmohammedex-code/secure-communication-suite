"""Benchmark SHA-256 and HMAC-SHA256 from the hashing module (Member 4).

Run from the repository root:

    python -m benchmarks.bench_hashing
    python -m benchmarks.plot_results

The first command times each operation over several input sizes and
writes benchmarks/results/hashing.csv. The second draws the charts.

Each measurement runs the operation in a loop long enough to last about
0.2 seconds, repeats that several times, and keeps the median, which is
less affected by background activity than the mean. Python's standard
library (hashlib, hmac) is timed too, as a baseline for comparison.

Timings depend on the machine, so the CSV records the machine details.
The benchmarks are not part of CI.
"""

import argparse
import csv
import hashlib
import hmac
import os
import platform
import statistics
import tempfile
import time
from pathlib import Path

import Crypto

from modules.hashing_module import generate_hmac, hash_file, sha256, verify_hmac

KB = 1024
MB = 1024 * KB

DEFAULT_SIZES = [64, 1 * KB, 16 * KB, 256 * KB, 1 * MB, 10 * MB]
DEFAULT_REPEATS = 7
TARGET_SECONDS = 0.2

RESULTS_DIR = Path(__file__).resolve().parent / "results"
FIELDS = [
    "operation",
    "implementation",
    "size_bytes",
    "repeats",
    "loops",
    "median_us",
    "min_us",
    "stdev_us",
    "throughput_mb_s",
    "python",
    "pycryptodome",
    "machine",
]


def machine_description():
    """Operating system and processor, recorded with every result."""
    return f"{platform.system()} {platform.release()}, {platform.processor() or platform.machine()}"


def time_operation(func, repeats=DEFAULT_REPEATS, target=TARGET_SECONDS):
    """Return (loops, per-call times in seconds) for `func`.

    The loop count is calibrated so each repeat lasts about `target`
    seconds; very fast operations are otherwise lost in timer noise.
    """
    func()  # warm-up
    loops = 1
    while True:
        start = time.perf_counter()
        for _ in range(loops):
            func()
        elapsed = time.perf_counter() - start
        if elapsed >= target or loops >= 1_000_000:
            break
        # Grow towards the target, at most 10x per step.
        loops = min(loops * 10, max(loops * 2, int(loops * target / max(elapsed, 1e-9))))

    times = []
    for _ in range(repeats):
        start = time.perf_counter()
        for _ in range(loops):
            func()
        times.append((time.perf_counter() - start) / loops)
    return loops, times


def build_cases(size, key, file_path):
    """Return (operation, implementation, callable) for one input size."""
    data = os.urandom(size)
    tag = generate_hmac(data, key)
    return [
        ("sha256", "hashing_module", lambda: sha256(data)),
        ("sha256", "hashlib", lambda: hashlib.sha256(data).hexdigest()),
        ("hash_file", "hashing_module", lambda: hash_file(file_path)),
        ("hmac_generate", "hashing_module", lambda: generate_hmac(data, key)),
        ("hmac_generate", "hmac", lambda: hmac.new(key, data, hashlib.sha256).digest()),
        ("hmac_verify", "hashing_module", lambda: verify_hmac(data, key, tag)),
    ], data


def run(sizes=DEFAULT_SIZES, repeats=DEFAULT_REPEATS, target=TARGET_SECONDS,
        output=RESULTS_DIR / "hashing.csv", quiet=False):
    """Run every case for every size and write the CSV. Returns the rows."""
    machine = machine_description()
    key = os.urandom(32)
    rows = []

    with tempfile.TemporaryDirectory() as folder:
        file_path = os.path.join(folder, "data.bin")
        for size in sizes:
            cases, data = build_cases(size, key, file_path)
            with open(file_path, "wb") as handle:
                handle.write(data)
            for operation, implementation, func in cases:
                rows.append(measure(operation, implementation, size, func,
                                    repeats, target, machine, quiet))

    write_csv(rows, output, quiet)
    return rows


def measure(operation, implementation, size, func, repeats, target, machine, quiet):
    """Time `func` and return one CSV row in the shared format."""
    loops, times = time_operation(func, repeats, target)
    median = statistics.median(times)
    row = {
        "operation": operation,
        "implementation": implementation,
        "size_bytes": size,
        "repeats": repeats,
        "loops": loops,
        "median_us": round(median * 1e6, 3),
        "min_us": round(min(times) * 1e6, 3),
        "stdev_us": round(statistics.stdev(times) * 1e6, 3) if repeats > 1 else 0.0,
        "throughput_mb_s": round(size / MB / median, 2),
        "python": platform.python_version(),
        "pycryptodome": Crypto.__version__,
        "machine": machine,
    }
    if not quiet:
        print(f"{operation:<16} {implementation:<15} {_size_label(size):>7}"
              f"  {row['median_us']:>12,.1f} us  {row['throughput_mb_s']:>9,.1f} MB/s")
    return row


def write_csv(rows, output, quiet=False):
    output = Path(output)
    output.parent.mkdir(parents=True, exist_ok=True)
    with open(output, "w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=FIELDS)
        writer.writeheader()
        writer.writerows(rows)
    if not quiet:
        print(f"\nWrote {len(rows)} rows to {output}")


def _size_label(size):
    if size >= MB:
        return f"{size // MB} MB"
    if size >= KB:
        return f"{size // KB} KB"
    return f"{size} B"


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--repeats", type=int, default=DEFAULT_REPEATS)
    parser.add_argument("--quick", action="store_true",
                        help="small sizes and short runs, to check the script works")
    parser.add_argument("--output", default=RESULTS_DIR / "hashing.csv")
    args = parser.parse_args(argv)

    if args.quick:
        run([64, 1 * KB], repeats=2, target=0.01, output=args.output)
    else:
        run(repeats=args.repeats, output=args.output)


if __name__ == "__main__":
    main()

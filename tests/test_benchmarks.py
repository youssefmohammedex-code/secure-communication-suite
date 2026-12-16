"""Smoke tests: the benchmarks run and write valid CSVs.

Uses tiny sizes and very short runs, so it checks the script works,
not how fast anything is.
"""

import csv
import os

import pytest

from benchmarks import bench_aes, bench_channel, bench_hashing, bench_rsa
from modules import aes_module


def test_benchmark_writes_csv(tmp_path):
    output = tmp_path / "hashing.csv"
    rows = bench_hashing.run([64, 1024], repeats=2, target=0.001,
                             output=output, quiet=True)

    with open(output, newline="", encoding="utf-8") as handle:
        written = list(csv.DictReader(handle))

    assert len(rows) == len(written) == 12  # 6 cases x 2 sizes
    assert set(written[0]) == set(bench_hashing.FIELDS)
    assert {r["operation"] for r in written} == {
        "sha256", "hash_file", "hmac_generate", "hmac_verify"}
    assert all(float(r["median_us"]) > 0 for r in written)


def test_rsa_benchmark_writes_csv(tmp_path):
    output = tmp_path / "rsa.csv"
    rows = bench_rsa.run(keygen_samples=1, repeats=2, target=0.001,
                         output=output, quiet=True)

    with open(output, newline="", encoding="utf-8") as handle:
        written = list(csv.DictReader(handle))

    assert len(rows) == len(written) == 1 + 6 * 2  # 1 key + 6 operations x 2 runs
    assert set(written[0]) == set(bench_rsa.FIELDS)
    assert {r["operation"] for r in written} == {
        "generate_key_pair", "encrypt", "decrypt", "sign", "verify",
        "import_public_key", "import_private_key"}
    assert all(float(r["time_ms"]) > 0 for r in written)


def test_rsa_quick_mode_runs(tmp_path, capsys):
    bench_rsa.main(["--quick", "--output", str(tmp_path / "rsa.csv")])
    assert "Wrote 13 rows" in capsys.readouterr().out


def test_aes_benchmark_writes_csv(tmp_path):
    output = tmp_path / "aes.csv"
    rows = bench_aes.run([64, 1024], repeats=2, target=0.001,
                         output=output, quiet=True, worker_batch_size=3)

    with open(output, newline="", encoding="utf-8") as handle:
        written = list(csv.DictReader(handle))

    # 6 operations x 2 sizes, 5 message rows, 2 worker rows.
    assert len(rows) == len(written) == 6 * 2 + 5 + 2
    assert set(written[0]) == set(bench_hashing.FIELDS)
    assert {"aes_encrypt", "decrypt_file", "hybrid_decrypt", "message_send",
            "worker_encrypt"} <= {r["operation"] for r in written}
    assert all(float(r["median_us"]) > 0 for r in written)


def test_message_round_trip_and_tamper():
    key, hmac_key = os.urandom(32), os.urandom(32)
    packet = bench_aes.protect_message(b"hello", key, hmac_key)
    assert bench_aes.open_message(packet, key, hmac_key) == b"hello"

    packet["counter"] = 2
    with pytest.raises(ValueError):
        bench_aes.open_message(packet, key, hmac_key)


def test_worker_batch_matches_direct_encryption():
    key = os.urandom(32)
    messages = [os.urandom(100) for _ in range(4)]
    worker_results = bench_aes.worker_batch(messages, key)
    assert len(worker_results) == 4
    for message, result in zip(messages, worker_results):
        assert aes_module.decrypt(result, key) == message


def test_aes_quick_mode_runs(tmp_path, capsys):
    bench_aes.main(["--quick", "--output", str(tmp_path / "aes.csv")])
    assert "Wrote 19 rows" in capsys.readouterr().out


def test_channel_benchmark_writes_csv(tmp_path):
    output = tmp_path / "channel.csv"
    rows = bench_channel.run(repeats=2, target=0.001, output=output, quiet=True)

    with open(output, newline="", encoding="utf-8") as handle:
        written = list(csv.DictReader(handle))

    assert len(rows) == len(written) == 5
    assert set(written[0]) == set(bench_hashing.FIELDS)
    assert written[0]["operation"] == "channel_round_trip"
    assert all(float(r["median_us"]) > 0 for r in written)


def test_channel_quick_mode_runs(tmp_path, capsys):
    bench_channel.main(["--quick", "--output", str(tmp_path / "channel.csv")])
    out = capsys.readouterr().out
    assert "Wrote 5 rows" in out
    assert "per round trip" in out


def test_quick_mode_runs(tmp_path, capsys):
    bench_hashing.main(["--quick", "--output", str(tmp_path / "out.csv")])
    assert "Wrote 12 rows" in capsys.readouterr().out

"""Smoke tests: the benchmarks run and write valid CSVs.

Uses tiny sizes and very short runs, so it checks the script works,
not how fast anything is.
"""

import csv

from benchmarks import bench_hashing, bench_rsa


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


def test_quick_mode_runs(tmp_path, capsys):
    bench_hashing.main(["--quick", "--output", str(tmp_path / "out.csv")])
    assert "Wrote 12 rows" in capsys.readouterr().out

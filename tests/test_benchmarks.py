"""Smoke test: the hashing benchmark runs and writes a valid CSV.

Uses tiny sizes and very short runs, so it checks the script works,
not how fast anything is.
"""

import csv

from benchmarks import bench_hashing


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


def test_quick_mode_runs(tmp_path, capsys):
    bench_hashing.main(["--quick", "--output", str(tmp_path / "out.csv")])
    assert "Wrote 12 rows" in capsys.readouterr().out

"""Reconcile the committed measurements and traceability data without rerunning timings."""

import csv
import math
import statistics
from collections import defaultdict
from pathlib import Path

from benchmarks.phase_c import OUT

DOC = Path(__file__).resolve().parents[1] / "docs" / "phase-c"


def read(path):
    with path.open(encoding="utf-8", newline="") as file:
        return list(csv.DictReader(file))


def check():
    samples = defaultdict(list)
    summary = read(OUT / "summary.csv")
    for r in read(OUT / "samples.csv"):
        key = (r["operation"], r["bytes_per_unit"], r["workers"])
        seconds = float(r["elapsed_s"]) / int(r["loops"])
        assert seconds > 0 and math.isclose(1000 * seconds, float(r["ms_per_call"]))
        assert int(r["sample"]) == len(samples[key]) + 1
        samples[key].append(seconds)
    assert len(samples) == len(summary)
    for r in summary:
        name, size = r["operation"], r["bytes_per_unit"]
        values = samples[name, size, r["workers"]]
        assert len(values) == int(r["repeats"]) == 7
        center = statistics.median(values)
        for field, stat in (
            ("median_ms", center),
            ("mean_ms", statistics.mean(values)),
            ("stdev_ms", statistics.stdev(values)),
        ):
            assert math.isclose(float(r[field]), 1000 * stat)
        rate = int(r["units_per_call"]) / center
        assert math.isclose(rate, float(r["units_s"]))
        if int(size):
            assert math.isclose(rate * int(size) / 2**20, float(r["MiB_s"]))
        if name == "parallel":
            baseline = statistics.median(samples["sequential", size, "1"])
            assert math.isclose(float(r["speedup"]), baseline / center)
    for row in read(OUT / "coverage.csv"):
        assert Path(row["module"]).is_file()
        pct = 100 * (1 - int(row["missed"]) / int(row["statements"]))
        assert abs(pct - float(row["percent"])) <= 0.0051
    rows = read(DOC / "traceability.csv")
    ids = {r["ID"] for r in rows}
    assert len(ids) == len(rows)
    srs = (DOC.parent / "requirements.md").read_text(encoding="utf-8")
    assert {
        line.split("|")[1].strip()
        for line in srs.splitlines()
        if line.startswith(("| FR-", "| NFR-"))
    } <= ids
    for r in rows:
        assert all(r.values())
        for item in r["Automated evidence"].split(" + "):
            if item != "none":
                assert (
                    OUT / item if item.endswith(".csv") else Path(item)
                ).is_file(), item
    print(f"Validated {len(rows)} requirements and {len(summary)} benchmark cases.")


if __name__ == "__main__":
    check()

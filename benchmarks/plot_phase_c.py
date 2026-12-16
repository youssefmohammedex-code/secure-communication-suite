"""Build all Phase C plots solely from measured CSV files."""

import csv
import json
import sys
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt

from benchmarks.phase_c import OUT, write

PALETTE = ["#115393", "#c44912", "#00796a", "#774597"]


def read(name):
    with (OUT / name).open(encoding="utf-8") as stream:
        return list(csv.DictReader(stream))


def canvas(title, detail, height=5):
    fig, ax = plt.subplots(figsize=(9, height))
    fig.subplots_adjust(left=0.14, bottom=0.17, top=0.78, right=0.96)
    fig.text(0.06, 0.91, title, fontsize=18, weight="bold", color="#132d49")
    fig.text(0.06, 0.845, detail, fontsize=10, color="#425971")
    ax.spines[["top", "right", "left"]].set_visible(False)
    ax.spines["bottom"].set_color("#c8d3df")
    ax.grid(axis="y", color="#dfe6ed", linewidth=0.8)
    ax.set_axisbelow(True)
    ax.tick_params(length=0, pad=7, colors="#243e59")
    return fig, ax


def save(fig, name):
    fig.savefig(
        OUT / (name + ".png"),
        dpi=300,
        facecolor="white",
        bbox_inches="tight",
        pad_inches=0.24,
    )
    plt.close(fig)


def size(n):
    if n < 1024:
        return f"{n} B"
    return f"{n // 1024} KiB" if n < 1048576 else f"{n // 1048576} MiB"


def series(
    rows,
    name,
    title,
    detail,
    cases,
    unit="Median time (ms)",
    field="median_ms",
    log=False,
):
    fig, ax = canvas(title, detail)
    for i, (op, workers, label) in enumerate(cases):
        selected = [
            r for r in rows if r["operation"] == op and int(r["workers"]) == workers
        ]
        x = [int(r["bytes_per_unit"]) for r in selected]
        y = [float(r[field]) for r in selected]
        ax.plot(
            range(len(x)),
            y,
            color=PALETTE[i],
            marker="os^D"[i],
            lw=2.4,
            label=label,
            markersize=7,
        )
    if log:
        ax.set_yscale("log")
        unit += " · log scale"
    elif name == "speedup":
        ax.axhline(1, ls="--", color="#394c63", label="Break-even")
        ax.set_ylim(bottom=0)
    else:
        ax.set_ylim(bottom=0)
    ax.set_xticks(range(len(x)), [size(v) for v in x])
    ax.set_xlabel("Payload per record", labelpad=9)
    ax.set_ylabel(unit, labelpad=8)
    if len(cases) > 1:
        ax.legend(frameon=False, loc="upper left", bbox_to_anchor=(0, -0.22), ncol=3)
    save(fig, name)


def main():
    if len(sys.argv) > 1:
        files = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))["files"]
        coverage = []
        for path, entry in files.items():
            s = entry["summary"]
            if s["num_statements"]:
                coverage.append(
                    {
                        "module": path.replace(chr(92), "/"),
                        "statements": s["num_statements"],
                        "missed": s["missing_lines"],
                        "percent": round(s["percent_covered"], 2),
                    }
                )
        write("coverage.csv", coverage)
    rows = read("summary.csv")
    detail = "Median of seven runs per size  /  fixed input per size  /  Windows 11"
    for stem, title in (
        ("aes", "AES-256-GCM in memory"),
        ("file", "Authenticated file processing"),
        ("hybrid", "RSA-OAEP and AES-GCM hybrid encryption"),
    ):
        series(
            rows,
            stem,
            title,
            detail,
            [(stem + "_encrypt", 1, "Encrypt"), (stem + "_decrypt", 1, "Decrypt")],
            log=True,
        )
    parallel = [("parallel", n, str(n) + " threads") for n in (2, 4)]
    batch = "Eight independent AES-GCM records per batch  /  persistent thread pools"
    series(
        rows,
        "parallel",
        "Sequential and parallel encryption",
        batch,
        [("sequential", 1, "Sequential"), *parallel],
        "Median batch time (ms)",
        log=True,
    )
    series(
        rows,
        "speedup",
        "Parallel AES speedup",
        batch,
        parallel,
        "Sequential time / threaded time",
        "speedup",
    )
    series(
        rows,
        "hash",
        "SHA-256 throughput",
        detail,
        [("sha256", 1, "Memory"), ("hash_file", 1, "File")],
        "Payload throughput (MiB/s)",
        "MiB_s",
    )
    series(
        rows,
        "hmac",
        "HMAC-SHA256 processing time",
        detail,
        [("hmac_generate", 1, "Generate"), ("hmac_verify", 1, "Verify")],
        log=True,
    )
    series(
        rows,
        "latency",
        "Encrypted echo round trip",
        "Authenticated loopback  /  one outstanding request",
        [("echo", 1, "Echo")],
    )
    series(
        rows,
        "throughput",
        "Encrypted echo payload rate",
        "Request bytes only  /  includes waiting for the verified reply",
        [("echo", 1, "Echo")],
        "Useful payload (MiB/s)",
        "MiB_s",
    )
    fig, ax = canvas(
        "Concurrent authenticated clients",
        "12 echoes per client per batch  /  1 KiB each  /  one server process",
    )
    multi = [r for r in rows if r["operation"] == "multi_echo"]
    ax.bar(
        [r["workers"] for r in multi],
        [float(r["units_s"]) for r in multi],
        color=PALETTE[0],
        width=0.55,
    )
    ax.set(xlabel="Simultaneous clients", ylabel="Aggregate echoes per second")
    save(fig, "clients")
    fig, ax = canvas(
        "RSA-2048 operation time",
        "OAEP uses 32 bytes  /  PSS uses 1 KiB  /  includes PEM parsing",
    )
    ops = ["generate_key_pair", "rsa_encrypt", "rsa_decrypt", "rsa_sign", "rsa_verify"]
    vals = [
        float(next(r["median_ms"] for r in rows if r["operation"] == op)) for op in ops
    ]
    ax.set_yscale("log")
    ax.set_ylim(min(vals) * 0.5, max(vals) * 2.5)
    ax.plot(
        ["Key pair", "Encrypt", "Decrypt", "Sign", "Verify"],
        vals,
        "o",
        color=PALETTE[0],
        ms=10,
    )
    for i, v in enumerate(vals):
        ax.annotate(
            f"{v:.3g}", (i, v), xytext=(0, 11), textcoords="offset points", ha="center"
        )
    ax.margins(x=0.1)
    ax.set_ylabel("Median time (ms) · log scale")
    save(fig, "rsa")
    fig, ax = canvas(
        "Verified connection latency",
        "TCP connect through encrypted welcome  /  excludes account login",
    )
    vals = [
        float(r["ms_per_call"])
        for r in read("samples.csv")
        if r["operation"] == "connect"
    ]
    ax.bar(range(1, len(vals) + 1), vals, color=PALETTE[2], width=0.62)
    ax.set(xlabel="Measured connection", ylabel="Elapsed time (ms)")
    save(fig, "handshake")
    data = sorted(read("coverage.csv"), key=lambda r: float(r["percent"]))
    fig, ax = canvas(
        "Statement coverage by module",
        "Strict regression run  /  empty package initializers omitted",
        8,
    )
    fig.subplots_adjust(left=0.36, top=0.8, bottom=0.09)
    bars = ax.barh(
        [r["module"] for r in data],
        [float(r["percent"]) for r in data],
        color=PALETTE[0],
    )
    ax.bar_label(bars, fmt="%.1f%%", padding=4, fontsize=9)
    ax.grid(False)
    ax.set(xlim=(0, 113), xticks=range(0, 101, 20), xlabel="Statements executed (%)")
    save(fig, "coverage")


if __name__ == "__main__":
    main()

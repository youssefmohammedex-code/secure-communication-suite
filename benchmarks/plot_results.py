"""Draw report charts and a results table from benchmarks/results/*.csv.

Run from the repository root after running the benchmarks:

    python -m benchmarks.plot_results

Needs matplotlib (pip install -r benchmarks/requirements.txt). It writes:

- results/hashing_throughput.png: throughput against input size
- results/hashing_vs_stdlib.png:  PyCryptodome against Python's standard library
- results/hashing_table.md:       the numbers, for the report
"""

import csv
from collections import defaultdict
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.ticker import FuncFormatter

RESULTS_DIR = Path(__file__).resolve().parent / "results"

# Categorical slots in fixed order, checked for colour-blind separation.
SERIES_COLORS = ["#257de0", "#f47230", "#00b894", "#f2a600"]
MARKERS = ["o", "s", "^", "D"]
INK = "#191919"
INK_SECONDARY = "#666666"
GRID = "#e6e6e6"

LABELS = {
    "sha256": "SHA-256 (bytes)",
    "hash_file": "SHA-256 (file)",
    "hmac_generate": "HMAC-SHA256 generate",
    "hmac_verify": "HMAC-SHA256 verify",
}
IMPLEMENTATION_LABELS = {
    "hashing_module": "hashing_module (PyCryptodome)",
    "hashlib": "Python standard library",
    "hmac": "Python standard library",
}


def load(path):
    with open(path, newline="", encoding="utf-8") as handle:
        rows = list(csv.DictReader(handle))
    for row in rows:
        row["size_bytes"] = int(row["size_bytes"])
        for key in ("median_us", "min_us", "stdev_us", "throughput_mb_s"):
            row[key] = float(row[key])
    return rows


def size_label(size):
    if size >= 1024 * 1024:
        return f"{size // (1024 * 1024)} MB"
    if size >= 1024:
        return f"{size // 1024} KB"
    return f"{size} B"


def _style(ax):
    for side in ("top", "right"):
        ax.spines[side].set_visible(False)
    for side in ("left", "bottom"):
        ax.spines[side].set_color(GRID)
    ax.tick_params(colors=INK_SECONDARY, labelsize=9)
    ax.grid(axis="y", color=GRID, linewidth=0.8)
    ax.set_axisbelow(True)


def _caption(fig, rows):
    first = rows[0]
    fig.text(0.01, 0.01,
             f"Median of {first['repeats']} runs. Python {first['python']}, "
             f"PyCryptodome {first['pycryptodome']}, {first['machine']}.",
             fontsize=7.5, color=INK_SECONDARY)


def plot_throughput(rows, output):
    """Throughput of each hashing_module operation against input size."""
    series = defaultdict(list)
    for row in rows:
        if row["implementation"] == "hashing_module":
            series[row["operation"]].append((row["size_bytes"], row["throughput_mb_s"]))

    fig, ax = plt.subplots(figsize=(8, 4.6), dpi=150)
    _style(ax)
    for index, operation in enumerate(LABELS):
        # verify is generate plus one comparison; its line hides under
        # generate's, so it is left to the table.
        if operation not in series or operation == "hmac_verify":
            continue
        points = sorted(series[operation])
        sizes = [p[0] for p in points]
        values = [p[1] for p in points]
        ax.plot(sizes, values, color=SERIES_COLORS[index], linewidth=2,
                marker=MARKERS[index], markersize=6, label=LABELS[operation],
                markeredgecolor="white", markeredgewidth=1)

    ax.set_xscale("log", base=2)
    sizes = sorted({row["size_bytes"] for row in rows})
    ax.set_xticks(sizes)
    ax.set_xticklabels([size_label(s) for s in sizes])
    ax.minorticks_off()
    ax.set_ylim(bottom=0)
    ax.yaxis.set_major_formatter(FuncFormatter(lambda v, _: f"{v:,.0f}"))
    ax.set_xlabel("Input size", color=INK_SECONDARY, fontsize=9)
    ax.set_ylabel("Throughput (MB/s)", color=INK_SECONDARY, fontsize=9)
    fig.suptitle("Hashing throughput by input size (higher is faster)",
                 x=0.01, ha="left", color=INK, fontsize=12, fontweight="bold")
    fig.text(0.01, 0.885, "HMAC verify takes the same time as generate.",
             fontsize=8.5, color=INK_SECONDARY)
    ax.legend(loc="lower right", frameon=False, fontsize=8.5, labelcolor=INK)
    fig.subplots_adjust(left=0.1, right=0.97, top=0.84, bottom=0.17)
    _caption(fig, rows)
    fig.savefig(output)
    plt.close(fig)


def _format_time(us):
    if us >= 1000:
        return f"{us / 1000:,.2f} ms"
    return f"{us:,.1f} µs"


def plot_vs_stdlib(rows, output):
    """Time per call, hashing_module against the standard library.

    Two panels with their own scales: a 1 KB input (about one chat
    packet), where per-call overhead dominates, and the largest input,
    where the hashing itself dominates.
    """
    sizes = sorted({row["size_bytes"] for row in rows})
    small = 1024 if 1024 in sizes else sizes[0]
    panels = [(small, f"{size_label(small)} input (about one chat packet)"),
              (sizes[-1], f"{size_label(sizes[-1])} input (a large file)")]
    pairs = [("sha256", "hashlib"), ("hmac_generate", "hmac")]
    values = {(r["operation"], r["implementation"], r["size_bytes"]): r["median_us"]
              for r in rows}

    fig, axes = plt.subplots(1, 2, figsize=(9, 4.4), dpi=150)
    width = 0.36
    gap = 0.02
    groups = list(range(len(pairs)))
    for ax, (size, title) in zip(axes, panels):
        _style(ax)
        ours = [values.get((op, "hashing_module", size), 0) for op, _ in pairs]
        theirs = [values.get((op, impl, size), 0) for op, impl in pairs]
        bars_a = ax.bar([g - width / 2 - gap for g in groups], ours, width,
                        color=SERIES_COLORS[0], label=IMPLEMENTATION_LABELS["hashing_module"])
        bars_b = ax.bar([g + width / 2 + gap for g in groups], theirs, width,
                        color=SERIES_COLORS[1], label=IMPLEMENTATION_LABELS["hashlib"])
        for bars in (bars_a, bars_b):
            ax.bar_label(bars, labels=[_format_time(b.get_height()) for b in bars],
                         padding=3, fontsize=8, color=INK)
        ax.set_xticks(groups)
        ax.set_xticklabels(["SHA-256", "HMAC-SHA256"], color=INK, fontsize=9.5)
        unit_ms = max(ours + theirs) >= 1000
        ax.yaxis.set_major_formatter(FuncFormatter(
            (lambda v, _: f"{v / 1000:,.0f}") if unit_ms else (lambda v, _: f"{v:,.0f}")))
        ax.set_ylabel("Time per call (ms)" if unit_ms else "Time per call (µs)",
                      color=INK_SECONDARY, fontsize=9)
        ax.set_title(title, loc="left", color=INK, fontsize=9.5)
        ax.margins(y=0.12)

    fig.suptitle("PyCryptodome against Python's standard library (lower is faster)",
                 x=0.01, ha="left", color=INK, fontsize=12, fontweight="bold")
    handles, labels = axes[0].get_legend_handles_labels()
    fig.legend(handles, labels, loc="upper left", bbox_to_anchor=(0.005, 0.93),
               ncol=2, frameon=False, fontsize=8.5, labelcolor=INK)
    fig.subplots_adjust(left=0.08, right=0.98, top=0.78, bottom=0.12, wspace=0.3)
    _caption(fig, rows)
    fig.savefig(output)
    plt.close(fig)


def write_table(rows, output):
    """Markdown table of the hashing_module results, one row per size."""
    operations = [op for op in LABELS if any(r["operation"] == op for r in rows)]
    by_key = {(r["operation"], r["size_bytes"]): r
              for r in rows if r["implementation"] == "hashing_module"}
    sizes = sorted({r["size_bytes"] for r in rows})

    lines = [
        "Median time per call and throughput, `hashing_module`.",
        "",
        "| Input | " + " | ".join(LABELS[op] for op in operations) + " |",
        "|---|" + "---|" * len(operations),
    ]
    for size in sizes:
        cells = []
        for op in operations:
            row = by_key.get((op, size))
            if row is None:
                cells.append("")
                continue
            cells.append(f"{_format_time(row['median_us'])} "
                         f"({row['throughput_mb_s']:,.0f} MB/s)")
        lines.append(f"| {size_label(size)} | " + " | ".join(cells) + " |")
    first = rows[0]
    footer = (f"Median of {first['repeats']} runs. Python {first['python']}, "
              f"PyCryptodome {first['pycryptodome']}, {first['machine']}.")
    lines += ["", footer, ""]
    Path(output).write_text("\n".join(lines), encoding="utf-8")


def main():
    rows = load(RESULTS_DIR / "hashing.csv")
    plot_throughput(rows, RESULTS_DIR / "hashing_throughput.png")
    plot_vs_stdlib(rows, RESULTS_DIR / "hashing_vs_stdlib.png")
    write_table(rows, RESULTS_DIR / "hashing_table.md")
    print(f"Wrote charts and table to {RESULTS_DIR}")


if __name__ == "__main__":
    main()

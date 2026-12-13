"""Draw report charts and a results table from benchmarks/results/*.csv.

Run from the repository root after running the benchmarks:

    python -m benchmarks.plot_results

Needs matplotlib (pip install -r benchmarks/requirements.txt). It writes:

- results/hashing_throughput.png: throughput against input size
- results/hashing_vs_stdlib.png:  PyCryptodome against Python's standard library
- results/hashing_table.md:       the numbers, for the report
- results/rsa_operations.png:     RSA operation times, split into key parsing and RSA work
- results/rsa_keygen.png:         the spread of RSA key generation times
- results/rsa_table.md:           the RSA numbers, for the report
- results/aes_throughput.png:     AES-GCM, file and hybrid encryption throughput
- results/message_cost.png:       where the time goes when sending one chat message
- results/aes_table.md:           the AES, message and worker numbers, for the report

A chart is skipped when its CSV has not been produced yet.
"""

import csv
import statistics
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


def _style(ax, grid_axis="y"):
    for side in ("top", "right"):
        ax.spines[side].set_visible(False)
    for side in ("left", "bottom"):
        ax.spines[side].set_color(GRID)
    ax.tick_params(colors=INK_SECONDARY, labelsize=9)
    ax.grid(axis=grid_axis, color=GRID, linewidth=0.8)
    ax.set_axisbelow(True)


def _caption(fig, rows):
    first = rows[0]
    fig.text(0.01, 0.01,
             f"Median of {first['repeats']} runs. Python {first['python']}, "
             f"PyCryptodome {first['pycryptodome']}, {first['machine']}.",
             fontsize=7.5, color=INK_SECONDARY)


# Hashing chart series, in colour-slot order. hmac_verify is left out: it
# is generate plus one comparison, and its line hides under generate's.
HASHING_SERIES = [("sha256", LABELS["sha256"]),
                  ("hash_file", LABELS["hash_file"]),
                  ("hmac_generate", LABELS["hmac_generate"])]


def plot_throughput(rows, output, series_spec=HASHING_SERIES,
                    title="Hashing throughput by input size (higher is faster)",
                    note="HMAC verify takes the same time as generate.",
                    legend_loc="lower right"):
    """Throughput of each operation in `series_spec` against input size."""
    series = defaultdict(list)
    for row in rows:
        if row["implementation"] in ("hashing_module", "aes_module", "rsa_module"):
            series[row["operation"]].append((row["size_bytes"], row["throughput_mb_s"]))

    fig, ax = plt.subplots(figsize=(8, 4.6), dpi=150)
    _style(ax)
    plotted_sizes = set()
    for index, (operation, label) in enumerate(series_spec):
        if operation not in series:
            continue
        points = sorted(series[operation])
        sizes = [p[0] for p in points]
        values = [p[1] for p in points]
        plotted_sizes.update(sizes)
        ax.plot(sizes, values, color=SERIES_COLORS[index], linewidth=2,
                marker=MARKERS[index], markersize=6, label=label,
                markeredgecolor="white", markeredgewidth=1)

    ax.set_xscale("log", base=2)
    sizes = sorted(plotted_sizes)
    ax.set_xticks(sizes)
    ax.set_xticklabels([size_label(s) for s in sizes])
    ax.minorticks_off()
    ax.set_ylim(bottom=0)
    ax.yaxis.set_major_formatter(FuncFormatter(lambda v, _: f"{v:,.0f}"))
    ax.set_xlabel("Input size", color=INK_SECONDARY, fontsize=9)
    ax.set_ylabel("Throughput (MB/s)", color=INK_SECONDARY, fontsize=9)
    fig.suptitle(title, x=0.01, ha="left", color=INK, fontsize=12, fontweight="bold")
    fig.text(0.01, 0.885, note, fontsize=8.5, color=INK_SECONDARY)
    ax.legend(loc=legend_loc, frameon=False, fontsize=8.5, labelcolor=INK)
    fig.subplots_adjust(left=0.1, right=0.97, top=0.84, bottom=0.17)
    _caption(fig, rows)
    fig.savefig(output)
    plt.close(fig)


def _format_rate(mb_s):
    if mb_s >= 10:
        return f"{mb_s:,.0f} MB/s"
    if mb_s >= 0.1:
        return f"{mb_s:.1f} MB/s"
    return "<0.1 MB/s"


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
                         f"({_format_rate(row['throughput_mb_s'])})")
        lines.append(f"| {size_label(size)} | " + " | ".join(cells) + " |")
    first = rows[0]
    footer = (f"Median of {first['repeats']} runs. Python {first['python']}, "
              f"PyCryptodome {first['pycryptodome']}, {first['machine']}.")
    lines += ["", footer, ""]
    Path(output).write_text("\n".join(lines), encoding="utf-8")


# --- RSA -------------------------------------------------------------------

RSA_OPERATIONS = [
    # (operation, label, key it parses on every call)
    ("encrypt", "Encrypt (OAEP, 32 B)", "import_public_key"),
    ("verify", "Verify (PSS, 1 KB)", "import_public_key"),
    ("decrypt", "Decrypt (OAEP, 32 B)", "import_private_key"),
    ("sign", "Sign (PSS, 1 KB)", "import_private_key"),
]


def load_rsa(path):
    with open(path, newline="", encoding="utf-8") as handle:
        rows = list(csv.DictReader(handle))
    for row in rows:
        row["time_ms"] = float(row["time_ms"])
        row["size_bytes"] = int(row["size_bytes"])
    return rows


def _rsa_samples(rows):
    samples = defaultdict(list)
    for row in rows:
        samples[row["operation"]].append(row["time_ms"])
    return samples


def _rsa_caption(fig, rows, note):
    first = rows[0]
    fig.text(0.01, 0.01,
             f"{note} Python {first['python']}, PyCryptodome {first['pycryptodome']}, "
             f"{first['machine']}.",
             fontsize=7.5, color=INK_SECONDARY)


def _format_ms(ms):
    return f"{ms:,.2f} ms" if ms < 10 else f"{ms:,.1f} ms"


def plot_rsa_operations(rows, output):
    """Stacked horizontal bars: time parsing the PEM key, then the RSA work."""
    medians = {op: statistics.median(times) for op, times in _rsa_samples(rows).items()}
    labels, parse, work = [], [], []
    for operation, label, key_op in RSA_OPERATIONS:
        total = medians[operation]
        parsing = min(medians[key_op], total)
        labels.append(label)
        parse.append(parsing)
        work.append(total - parsing)

    fig, ax = plt.subplots(figsize=(8, 4.2), dpi=150)
    _style(ax, grid_axis="x")
    positions = list(range(len(labels)))[::-1]
    height = 0.55
    ax.barh(positions, parse, height, color=SERIES_COLORS[1],
            edgecolor="white", linewidth=1, label="Parsing the PEM key")
    ax.barh(positions, work, height, left=parse, color=SERIES_COLORS[0],
            edgecolor="white", linewidth=1, label="RSA operation")
    for y, p, w in zip(positions, parse, work):
        ax.text(p + w + max(parse) * 0.015, y, _format_ms(p + w),
                va="center", fontsize=8.5, color=INK)

    ax.set_yticks(positions)
    ax.set_yticklabels(labels, color=INK, fontsize=9.5)
    ax.tick_params(axis="y", length=0)
    ax.set_xlabel("Median time per call (ms)", color=INK_SECONDARY, fontsize=9)
    ax.margins(x=0.12)
    fig.suptitle("RSA-2048 operation times (shorter is faster)",
                 x=0.01, ha="left", color=INK, fontsize=12, fontweight="bold")
    fig.text(0.01, 0.885,
             "rsa_module parses the key from PEM on every call; for the private key "
             "that is most of the time.",
             fontsize=8.5, color=INK_SECONDARY)
    handles, legend_labels = ax.get_legend_handles_labels()
    fig.legend(handles, legend_labels, loc="upper left", bbox_to_anchor=(0.005, 0.86),
               ncol=2, frameon=False, fontsize=8.5, labelcolor=INK)
    fig.subplots_adjust(left=0.22, right=0.97, top=0.76, bottom=0.15)
    repeats = sum(1 for r in rows if r["operation"] == "encrypt")
    _rsa_caption(fig, rows, f"Median of {repeats} runs.")
    fig.savefig(output)
    plt.close(fig)


def plot_rsa_keygen(rows, output):
    """Every key generation time as a dot, with the median marked."""
    times = sorted(_rsa_samples(rows)["generate_key_pair"])
    median = statistics.median(times)

    fig, ax = plt.subplots(figsize=(8, 3.2), dpi=150)
    _style(ax, grid_axis="x")
    # Spread dots vertically by rank so overlapping values stay visible.
    jitter = [((i * 7) % 11 - 5) * 0.035 for i in range(len(times))]
    ax.scatter(times, jitter, s=42, color=SERIES_COLORS[0],
               edgecolor="white", linewidth=1, zorder=3)
    ax.axvline(median, color=INK, linewidth=1, linestyle="--", zorder=2)
    ax.text(median, 0.27, f" median {median:,.0f} ms", color=INK, fontsize=8.5,
            va="bottom", ha="left")
    ax.set_ylim(-0.32, 0.38)
    ax.set_yticks([])
    ax.spines["left"].set_visible(False)
    ax.set_xlim(left=0)
    ax.xaxis.set_major_formatter(FuncFormatter(lambda v, _: f"{v:,.0f}"))
    ax.set_xlabel("Time to generate one key pair (ms)", color=INK_SECONDARY, fontsize=9)
    fig.suptitle(f"RSA-2048 key generation, {len(times)} keys",
                 x=0.01, ha="left", color=INK, fontsize=12, fontweight="bold")
    fig.text(0.01, 0.84,
             f"Finding random primes takes a variable time: from {times[0]:,.0f} ms "
             f"to {times[-1]:,.0f} ms here.",
             fontsize=8.5, color=INK_SECONDARY)
    fig.subplots_adjust(left=0.04, right=0.97, top=0.76, bottom=0.22)
    _rsa_caption(fig, rows, "Each dot is one key.")
    fig.savefig(output)
    plt.close(fig)


def write_rsa_table(rows, output):
    samples = _rsa_samples(rows)
    keygen = samples["generate_key_pair"]
    keygen_row = (f"| Generate key pair | | {_format_ms(statistics.median(keygen))} "
                  f"(range {min(keygen):,.0f} to {max(keygen):,.0f} ms, {len(keygen)} keys) | "
                  f"{1000 / statistics.median(keygen):,.1f} |")
    lines = [
        "RSA-2048 from `rsa_module`. Times are medians; key generation also shows its range.",
        "",
        "| Operation | Input | Median time | Per second |",
        "|---|---|---|---|",
        keygen_row,
    ]
    extra = [("import_public_key", "Parse public key (PEM)", None),
             ("import_private_key", "Parse private key (PEM)", None)]
    for operation, label, _ in RSA_OPERATIONS + extra:
        median = statistics.median(samples[operation])
        size = next(r["size_bytes"] for r in rows if r["operation"] == operation)
        lines.append(f"| {label.split(' (')[0]} | {size_label(size)} | "
                     f"{_format_ms(median)} | {1000 / median:,.0f} |")
    first = rows[0]
    footer = (f"Python {first['python']}, PyCryptodome {first['pycryptodome']}, "
              f"{first['machine']}.")
    lines += ["", footer, ""]
    Path(output).write_text("\n".join(lines), encoding="utf-8")


# --- AES ---------------------------------------------------------------------

AES_SERIES = [("aes_encrypt", "AES-GCM encrypt (bytes in memory)"),
              ("encrypt_file", "AES-GCM encrypt (file)"),
              ("hybrid_encrypt", "Hybrid encrypt (RSA-OAEP key + AES-GCM)")]

MESSAGE_PARTS = [("message_part_aes", "AES-GCM encryption"),
                 ("message_part_encode", "Base64 and JSON"),
                 ("message_part_hmac", "HMAC-SHA256")]


def plot_message_cost(rows, output):
    """One stacked bar: where the time goes when sending one 1 KB message."""
    medians = {r["operation"]: r["median_us"] for r in rows
               if r["implementation"] == "estimate"}
    total = medians["message_send"]
    parts = [(label, medians[op]) for op, label in MESSAGE_PARTS]
    other = max(total - sum(value for _, value in parts), 0)
    parts.append(("Building the packet and the rest", other))

    fig, ax = plt.subplots(figsize=(8, 3.0), dpi=150)
    _style(ax, grid_axis="x")
    left = 0
    for index, (label, value) in enumerate(parts):
        ax.barh([0], [value], 0.5, left=left, color=SERIES_COLORS[index],
                edgecolor="white", linewidth=2, label=f"{label}: {value:,.0f} µs")
        left += value
    ax.text(left + total * 0.01, 0, f"{total:,.0f} µs", va="center", fontsize=9, color=INK)
    ax.set_yticks([])
    ax.spines["left"].set_visible(False)
    ax.set_xlim(0, total * 1.12)
    ax.set_xlabel("Time (µs)", color=INK_SECONDARY, fontsize=9)
    fig.suptitle("Sending one 1 KB chat message securely",
                 x=0.01, ha="left", color=INK, fontsize=12, fontweight="bold")
    fig.text(0.01, 0.80,
             f"Receiving (HMAC check, then decryption) takes "
             f"{medians['message_receive']:,.0f} µs. Built from the agreed parts; "
             "the secure channel itself is not written yet.",
             fontsize=8.5, color=INK_SECONDARY)
    ax.legend(loc="upper left", bbox_to_anchor=(0, -0.42), ncol=2,
              frameon=False, fontsize=8.5, labelcolor=INK)
    fig.subplots_adjust(left=0.03, right=0.97, top=0.70, bottom=0.42)
    _caption(fig, rows)
    fig.savefig(output)
    plt.close(fig)


def write_aes_table(rows, output):
    by_key = {(r["operation"], r["size_bytes"]): r for r in rows}
    operations = [("aes_encrypt", "AES-GCM encrypt"), ("aes_decrypt", "AES-GCM decrypt"),
                  ("encrypt_file", "Encrypt file"), ("decrypt_file", "Decrypt file"),
                  ("hybrid_encrypt", "Hybrid encrypt"), ("hybrid_decrypt", "Hybrid decrypt")]
    sizes = sorted({r["size_bytes"] for r in rows if r["operation"] == "aes_encrypt"})

    def cell(row):
        return f"{_format_time(row['median_us'])} ({_format_rate(row['throughput_mb_s'])})"

    lines = ["Median time per call and throughput.", "",
             "| Input | " + " | ".join(label for _, label in operations) + " |",
             "|---|" + "---|" * len(operations)]
    for size in sizes:
        cells = [cell(by_key[(op, size)]) if (op, size) in by_key else ""
                 for op, _ in operations]
        lines.append(f"| {size_label(size)} | " + " | ".join(cells) + " |")

    lines += ["", "One 1 KB chat message, built from the agreed parts:", "",
              "| Step | Median time |", "|---|---|"]
    for op, label in [("message_send", "Send: encrypt, encode, HMAC"),
                      ("message_receive", "Receive: check HMAC, decode, decrypt")] + MESSAGE_PARTS:
        row = by_key.get((op, 1024))
        if row:
            lines.append(f"| {label} | {_format_time(row['median_us'])} |")

    worker = by_key.get(("worker_encrypt", 1024))
    direct = by_key.get(("direct_encrypt", 1024))
    if worker and direct:
        lines += ["", "Encrypting a batch of 1 KB messages, per message:", "",
                  "| Method | Median time |", "|---|---|",
                  f"| `encrypt()` called directly | {_format_time(direct['median_us'])} |",
                  f"| Through `EncryptionWorker` | {_format_time(worker['median_us'])} |"]

    first = rows[0]
    footer = (f"Median of {first['repeats']} runs. Python {first['python']}, "
              f"PyCryptodome {first['pycryptodome']}, {first['machine']}.")
    lines += ["", footer, ""]
    Path(output).write_text("\n".join(lines), encoding="utf-8")


def main():
    hashing_csv = RESULTS_DIR / "hashing.csv"
    if hashing_csv.exists():
        rows = load(hashing_csv)
        plot_throughput(rows, RESULTS_DIR / "hashing_throughput.png")
        plot_vs_stdlib(rows, RESULTS_DIR / "hashing_vs_stdlib.png")
        write_table(rows, RESULTS_DIR / "hashing_table.md")
        print("Drew hashing charts and table")

    rsa_csv = RESULTS_DIR / "rsa.csv"
    if rsa_csv.exists():
        rows = load_rsa(rsa_csv)
        plot_rsa_operations(rows, RESULTS_DIR / "rsa_operations.png")
        plot_rsa_keygen(rows, RESULTS_DIR / "rsa_keygen.png")
        write_rsa_table(rows, RESULTS_DIR / "rsa_table.md")
        print("Drew RSA charts and table")

    aes_csv = RESULTS_DIR / "aes.csv"
    if aes_csv.exists():
        rows = load(aes_csv)
        plot_throughput(rows, RESULTS_DIR / "aes_throughput.png", AES_SERIES,
                        title="AES-256-GCM throughput by input size (higher is faster)",
                        note="Decryption takes the same time as encryption. "
                             "File times include reading and writing the files.",
                        legend_loc="upper left")
        plot_message_cost(rows, RESULTS_DIR / "message_cost.png")
        write_aes_table(rows, RESULTS_DIR / "aes_table.md")
        print("Drew AES charts and table")

    print(f"Results are in {RESULTS_DIR}")


if __name__ == "__main__":
    main()

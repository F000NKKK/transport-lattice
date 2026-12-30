"""Compare two Async revisions using the same-runner Tokio control.

All deltas are candidate / baseline - 1; positive is faster only for throughput.
The ratio-of-ratios is a noise diagnostic, not a significance test.
"""

import csv
import io
import statistics
import sys
from pathlib import Path

from profile_tcp_scale import COUNTS, MESSAGES, MODES, WARMUP, parse_cpu, parse_summary
from summarize_concurrency import summarize

VARIANTS = ("baseline", "candidate")


def revision_metrics(directory):
    summary = io.StringIO()
    with (directory / "scale-rounds.csv").open(newline="", encoding="utf-8-sig") as source:
        summarize(source, summary, (100, 500, 1000), range(4), 100)
    summary.seek(0)
    metrics = {}
    for row in csv.DictReader(summary):
        count, size = int(row["connections"]), int(row["payload_bytes"])
        for metric, field in (
            ("echoes_per_second", "echoes_per_second"),
            ("p50_ns", "p50_ns"),
            ("p95_ns", "p95_ns"),
            ("p99_ns", "p99_ns"),
        ):
            metrics[metric, count, size] = tuple(
                float(row[f"{mode}_median_{field}"]) for mode in MODES
            )
    profile = directory / "profile"
    total = COUNTS["cpu"] * (WARMUP + MESSAGES)
    def cpu(mode):
        values = []
        for number in range(4):
            user, system, _, _ = parse_cpu(profile / f"{mode}-cpu-{number}.txt")
            values.append((user + system) * 1e9 / total)
        return statistics.median(values)

    metrics["server_cpu_ns_per_echo", COUNTS["cpu"], 64] = tuple(
        cpu(mode) for mode in MODES
    )
    for workload in ("dense", "sparse"):
        metrics[f"{workload}_epoll_ctl", COUNTS[workload], 64] = tuple(
            parse_summary(profile / f"{mode}-{workload}-strace.txt")["epoll_ctl"]
            for mode in MODES
        )
    return metrics


def compare(directory, output):
    baseline, candidate = (revision_metrics(directory / variant) for variant in VARIANTS)
    if baseline.keys() != candidate.keys():
        raise ValueError("Mismatched revision metrics")
    writer = csv.writer(output)
    writer.writerow(["metric", "connections", "payload_bytes",
                     "baseline_lattice", "candidate_lattice",
                     "baseline_tokio", "candidate_tokio",
                     "lattice_change_percent", "tokio_change_percent",
                     "control_normalized_change_percent"])
    for key, (old_lattice, old_tokio) in baseline.items():
        new_lattice, new_tokio = candidate[key]
        lattice_ratio = new_lattice / old_lattice
        tokio_ratio = new_tokio / old_tokio
        writer.writerow([*key, *(f"{value:.6f}" for value in (
            old_lattice, new_lattice, old_tokio, new_tokio,
            100 * (lattice_ratio - 1), 100 * (tokio_ratio - 1),
            100 * (lattice_ratio / tokio_ratio - 1),
        ))])


if __name__ == "__main__":
    with Path(sys.argv[2]).open("w", newline="", encoding="utf-8") as output:
        compare(Path(sys.argv[1]), output)

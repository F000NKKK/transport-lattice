"""Validate paired TCP echo workloads and summarize throughput and RTT."""

import csv
import itertools
import statistics
import sys
from pathlib import Path

SIZES = (64, 1200)
MODES = ("lattice", "tokio")
FIELDS = ("connections", "payload_bytes", "round", "implementation",
          "completed", "elapsed_ns", "p50_ns", "p95_ns", "p99_ns")


def summarize(source, output, connections=(1, 8, 32, 64), rounds=range(6), messages=300):
    reader = csv.DictReader(source)
    if reader.fieldnames != list(FIELDS):
        raise ValueError("Invalid benchmark header")
    expected = set(itertools.product(connections, SIZES, rounds, MODES))
    measurements = {}
    for row in reader:
        if None in row or any(value is None for value in row.values()):
            raise ValueError("Malformed benchmark row")
        count, size, round_number = (int(row[key]) for key in FIELDS[:3])
        key = (count, size, round_number, row["implementation"])
        completed, elapsed, p50, p95, p99 = (int(row[key]) for key in FIELDS[4:])
        if (key not in expected or key in measurements
                or completed != count * messages or not 0 < p50 <= p95 <= p99 <= elapsed):
            raise ValueError(f"Invalid measurement: {key}")
        measurements[key] = (completed * 1e9 / elapsed, p50, p95, p99)
    if measurements.keys() != expected:
        raise ValueError(f"Missing measurements: {expected - measurements.keys()}")

    writer = csv.writer(output)
    writer.writerow(["connections", "payload_bytes", "lattice_median_echoes_per_second",
                     "tokio_median_echoes_per_second", "paired_throughput_gain_percent",
                     "lattice_median_p50_ns", "tokio_median_p50_ns",
                     "lattice_median_p95_ns", "tokio_median_p95_ns",
                     "lattice_median_p99_ns", "tokio_median_p99_ns",
                     "paired_p99_reduction_percent"])
    for count, size in itertools.product(connections, SIZES):
        lattice, tokio = (
            [measurements[count, size, round_number, mode] for round_number in rounds]
            for mode in MODES
        )
        gain = statistics.median(100 * (new[0] / old[0] - 1) for new, old in zip(lattice, tokio))
        p99 = statistics.median(100 * (1 - new[3] / old[3]) for new, old in zip(lattice, tokio))
        writer.writerow([count, size,
                         f"{statistics.median(row[0] for row in lattice):.3f}",
                         f"{statistics.median(row[0] for row in tokio):.3f}",
                         f"{gain:.3f}",
                         *(statistics.median(row[index] for row in mode)
                           for index in (1, 2, 3) for mode in (lattice, tokio)),
                         f"{p99:.3f}"])


if __name__ == "__main__":
    with Path(sys.argv[1]).open(newline="", encoding="utf-8-sig") as source:
        with Path(sys.argv[2]).open("w", newline="", encoding="utf-8") as output:
            if len(sys.argv) == 4 and sys.argv[3] == "--scale":
                summarize(source, output, (100, 500, 1000), range(4), 100)
            elif len(sys.argv) == 3:
                summarize(source, output)
            else:
                raise SystemExit("Expected optional --scale argument")

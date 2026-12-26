"""Validate paired TCP capacity rounds and report time and receive counts."""

import csv
import itertools
import math
import statistics
import sys
from pathlib import Path

SIZES = (8192, 65536)
CAPACITIES = (8192, 65536)
ROUNDS = range(12)
IMPLEMENTATIONS = ("lattice", "lattice-direct", "tokio")
FIELDS = ("write_bytes", "capacity", "round", "implementation",
          "ns_per_byte", "reads", "max_read_bytes")
CHUNKS = 256


def summarize(source, output):
    reader = csv.DictReader(source)
    if reader.fieldnames != list(FIELDS):
        raise ValueError("Invalid benchmark header")
    expected = set(itertools.product(SIZES, CAPACITIES, ROUNDS, IMPLEMENTATIONS))
    measurements = {}
    for row in reader:
        if None in row or any(value is None for value in row.values()):
            raise ValueError("Malformed benchmark row")
        size, capacity, round_number = (int(row[key]) for key in FIELDS[:3])
        key = (size, capacity, round_number, row["implementation"])
        ns = float(row["ns_per_byte"])
        reads = int(row["reads"])
        maximum = int(row["max_read_bytes"])
        total = size * CHUNKS
        if (key not in expected or key in measurements or not math.isfinite(ns)
                or ns <= 0 or not 1 <= reads <= total
                or not 1 <= maximum <= min(capacity, total)
                or reads * maximum < total):
            raise ValueError(f"Invalid measurement: {key}")
        measurements[key] = (ns, reads, maximum)
    if measurements.keys() != expected:
        raise ValueError(f"Missing measurements: {expected - measurements.keys()}")

    writer = csv.writer(output)
    writer.writerow(["write_bytes", "capacity", "split_median_ns_per_byte",
                     "direct_median_ns_per_byte", "tokio_median_ns_per_byte",
                     "split_median_reads", "direct_median_reads", "tokio_median_reads",
                     "split_max_read_bytes", "direct_max_read_bytes", "tokio_max_read_bytes",
                     "split_vs_tokio_percent", "direct_vs_tokio_percent",
                     "direct_vs_split_percent"])
    for size, capacity in itertools.product(SIZES, CAPACITIES):
        split, direct, tokio = (
            [measurements[size, capacity, round_number, mode] for round_number in ROUNDS]
            for mode in IMPLEMENTATIONS
        )

        def reduction(new, old):
            return statistics.median(
                100 * (1 - n[0] / o[0]) for n, o in zip(new, old)
            )

        modes = (split, direct, tokio)
        writer.writerow([size, capacity,
                         *(f"{statistics.median(row[0] for row in mode):.6f}" for mode in modes),
                         *(statistics.median(row[1] for row in mode) for mode in modes),
                         *(max(row[2] for row in mode) for mode in modes),
                         f"{reduction(split, tokio):.3f}",
                         f"{reduction(direct, tokio):.3f}",
                         f"{reduction(direct, split):.3f}"])


if __name__ == "__main__":
    with Path(sys.argv[1]).open(newline="", encoding="utf-8-sig") as source:
        with Path(sys.argv[2]).open("w", newline="", encoding="utf-8") as output:
            summarize(source, output)

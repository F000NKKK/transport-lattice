"""Validate all paired rounds and report the median and range of round means."""

import csv
import itertools
import math
import statistics
import sys
from pathlib import Path

FAMILIES = ("ipv4", "ipv6")
SIZES = (64, 512, 1200)
MODES = ("unconnected", "connected")
IMPLEMENTATIONS = ("lattice", "tokio")
ROUNDS = range(8)
FIELDS = ("family", "payload_bytes", "socket", "round", "implementation", "mean_ns")


def summarize(source, output):
    reader = csv.DictReader(source)
    if reader.fieldnames != list(FIELDS):
        raise ValueError("Invalid benchmark CSV header")
    expected = set(itertools.product(FAMILIES, SIZES, MODES, ROUNDS, IMPLEMENTATIONS))
    measurements = {}
    for row in reader:
        if None in row or any(value is None for value in row.values()):
            raise ValueError("Invalid benchmark CSV row")
        key = (row["family"], int(row["payload_bytes"]), row["socket"],
               int(row["round"]), row["implementation"])
        value = float(row["mean_ns"])
        if key not in expected or key in measurements or not math.isfinite(value) or value <= 0:
            raise ValueError(f"Unexpected or invalid measurement: {key}")
        measurements[key] = value
    if measurements.keys() != expected:
        raise ValueError(f"Missing measurements: {expected - measurements.keys()}")

    writer = csv.writer(output)
    writer.writerow(["family", "payload_bytes", "socket",
                     "lattice_median_ns", "lattice_min_ns", "lattice_max_ns",
                     "tokio_median_ns", "tokio_min_ns", "tokio_max_ns",
                     "paired_reduction_percent_median"])
    for family, size, mode in itertools.product(FAMILIES, SIZES, MODES):
        prefix = (family, size, mode)
        lattice, tokio = (
            [measurements[(*prefix, round_number, implementation)] for round_number in ROUNDS]
            for implementation in IMPLEMENTATIONS
        )
        reductions = [100 * (1 - new / old) for new, old in zip(lattice, tokio)]
        values = [statistics.median(lattice), min(lattice), max(lattice),
                  statistics.median(tokio), min(tokio), max(tokio),
                  statistics.median(reductions)]
        writer.writerow([*prefix, *(f"{value:.3f}" for value in values)])


if __name__ == "__main__":
    with Path(sys.argv[1]).open(newline="", encoding="utf-8-sig") as source:
        with Path(sys.argv[2]).open("w", newline="", encoding="utf-8") as output:
            summarize(source, output)

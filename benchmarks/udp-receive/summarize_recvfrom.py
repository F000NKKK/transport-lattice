"""Summarize paired recvfrom/recvmsg rounds from the Rust test log."""

import csv
import itertools
import math
import statistics
import sys
from pathlib import Path

FAMILIES = ("ipv4", "ipv6")
SIZES = (64, 512, 1200)
ROUNDS = range(8)
MODES = ("recvfrom", "recvmsg")
HEADER = "family,payload_bytes,round,mode,mean_ns"


def summarize(lines, output):
    rows = [line.strip() for line in lines if line.startswith(("ipv4,", "ipv6,"))]
    if sum(line.strip() == HEADER for line in lines) != 1:
        raise ValueError("Missing or repeated benchmark header")
    expected = set(itertools.product(FAMILIES, SIZES, ROUNDS, MODES))
    measurements = {}
    for family, size, round_number, mode, mean in csv.reader(rows):
        key = (family, int(size), int(round_number), mode)
        value = float(mean)
        if key not in expected or key in measurements or not math.isfinite(value) or value <= 0:
            raise ValueError(f"Invalid measurement: {key}")
        measurements[key] = value
    if measurements.keys() != expected:
        raise ValueError(f"Missing measurements: {expected - measurements.keys()}")

    writer = csv.writer(output)
    writer.writerow(["family", "payload_bytes", "recvfrom_median_ns", "recvmsg_median_ns",
                     "paired_reduction_percent_median"])
    for family, size in itertools.product(FAMILIES, SIZES):
        direct, reference = (
            [measurements[family, size, round_number, mode] for round_number in ROUNDS]
            for mode in MODES
        )
        reduction = statistics.median(100 * (1 - new / old) for new, old in zip(direct, reference))
        writer.writerow([family, size, f"{statistics.median(direct):.3f}",
                         f"{statistics.median(reference):.3f}", f"{reduction:.3f}"])


if __name__ == "__main__":
    lines = Path(sys.argv[1]).read_text(encoding="utf-8").splitlines()
    with Path(sys.argv[2]).open("w", newline="", encoding="utf-8") as output:
        summarize(lines, output)

"""Validate connected UDP benchmark logs and emit comparable CSV artifacts."""

import csv
import itertools
import math
from pathlib import Path
import sys


def main(log: Path) -> None:
    families = ("127.0.0.1:0", "[::1]:0")
    sizes = (64, 512, 1200)
    operations = ("borrowed", "owned")
    paths = ("decoded", "cached")
    expected = {
        (family, size, f"{operation}_{path}")
        for family, size, operation, path in itertools.product(
            families, sizes, operations, paths
        )
    }
    prefix = "connected_udp,"
    lines = [
        line.removeprefix(prefix)
        for line in log.read_text(encoding="utf-8").splitlines()
        if line.startswith(prefix)
    ]
    reader = csv.DictReader(lines)
    fields = ["family", "payload_bytes", "mode", "median_ns", "min_ns", "max_ns"]
    if reader.fieldnames != fields:
        raise SystemExit("Invalid connected UDP header")
    measurements = {}
    for row in reader:
        key = (row["family"], int(row["payload_bytes"]), row["mode"])
        median, low, high = (float(row[field]) for field in fields[3:])
        if (key not in expected or key in measurements
                or not all(math.isfinite(v) for v in (median, low, high))
                or not 0 < low <= median <= high):
            raise SystemExit(f"Invalid connected UDP row: {row}")
        measurements[key] = median
    if measurements.keys() != expected:
        raise SystemExit(f"Missing connected UDP rows: {expected - measurements.keys()}")

    log.with_suffix(".csv").write_text("\n".join(lines) + "\n", encoding="utf-8")
    comparison = log.with_name(log.stem + "-comparison.csv")
    with comparison.open("w", newline="", encoding="utf-8") as output:
        writer = csv.writer(output)
        writer.writerow(["family", "payload_bytes", "operation",
                         "decoded_median_ns", "cached_median_ns", "reduction_percent"])
        for family, size, operation in itertools.product(families, sizes, operations):
            old = measurements[family, size, f"{operation}_decoded"]
            new = measurements[family, size, f"{operation}_cached"]
            writer.writerow([family, size, operation, old, new,
                             f"{100 * (1 - new / old):.3f}"])


if __name__ == "__main__":
    main(Path(sys.argv[1]))

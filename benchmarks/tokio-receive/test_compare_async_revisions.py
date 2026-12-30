"""Regression tests for the Async A/B report, using deterministic fixture data."""

import csv
import io
import tempfile
import unittest
from pathlib import Path

from compare_async_revisions import compare
from summarize_concurrency import FIELDS


def fixture(directory, slowdown):
    directory.mkdir()
    with (directory / "scale-rounds.csv").open("w", newline="") as output:
        writer = csv.writer(output)
        writer.writerow(FIELDS)
        for count in (100, 500, 1000):
            for size in (64, 1200):
                for number in range(4):
                    for mode in ("lattice", "tokio"):
                        elapsed = slowdown * (1000000 if mode == "lattice" else 2000000)
                        writer.writerow([count, size, number, mode, count * 100,
                                         elapsed, 10, 20, 30])
    profile = directory / "profile"
    profile.mkdir()
    for mode in ("lattice", "tokio"):
        for number in range(4):
            (profile / f"{mode}-cpu-{number}.txt").write_text(f"{slowdown},0,1,1\n")
        for workload in ("dense", "sparse"):
            (profile / f"{mode}-{workload}-strace.txt").write_text(
                "100.00 0.000100 10 10 epoll_ctl\n"
                "100.00 0.000100 10 10 total\n"
            )


class ComparisonTest(unittest.TestCase):
    def test_control_normalizes_shared_slowdown(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            fixture(root / "baseline", 1)
            fixture(root / "candidate", 2)
            result = io.StringIO()
            compare(root, result)
            rows = list(csv.DictReader(io.StringIO(result.getvalue())))
            self.assertEqual(len(rows), 27)
            rate = next(row for row in rows if row["metric"] == "echoes_per_second")
            self.assertEqual(float(rate["lattice_change_percent"]), -50)
            self.assertEqual(float(rate["tokio_change_percent"]), -50)
            self.assertEqual(float(rate["control_normalized_change_percent"]), 0)
            cpu = next(row for row in rows if row["metric"] == "server_cpu_ns_per_echo")
            self.assertEqual(float(cpu["lattice_change_percent"]), 100)
            self.assertEqual(float(cpu["control_normalized_change_percent"]), 0)

    def test_rejects_missing_round(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            fixture(root / "baseline", 1)
            fixture(root / "candidate", 1)
            path = root / "candidate" / "scale-rounds.csv"
            path.write_text("\n".join(path.read_text().splitlines()[:-1]) + "\n")
            with self.assertRaises(ValueError):
                compare(root, io.StringIO())

    def test_rejects_invalid_cpu_sample(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            fixture(root / "baseline", 1)
            fixture(root / "candidate", 1)
            (root / "candidate" / "profile" / "lattice-cpu-0.txt").write_text("0,0,1,1\n")
            with self.assertRaises(ValueError):
                compare(root, io.StringIO())


if __name__ == "__main__":
    unittest.main()

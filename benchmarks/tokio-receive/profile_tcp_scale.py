"""Count Linux server syscalls for an identical TCP echo workload.

The client is a separate, untraced process. The raw strace tables are kept;
traced wall times are deliberately not compared.
"""

import csv
import math
import os
from pathlib import Path
import selectors
import signal
import subprocess
import statistics
import sys

MODES = ("lattice", "tokio")
COUNTS = {'dense': 100, 'sparse': 1, 'cpu': 1000}
WARMUP = 20
MESSAGES = 100
TIMEOUT = 100


def parse_summary(path):
    counts = {}
    total = None
    for line in path.read_text().splitlines():
        fields = line.split()
        if len(fields) not in (5, 6):
            continue
        try:
            calls = int(fields[3])
            float(fields[0])
        except ValueError:
            continue
        name = fields[-1]
        if name == "total":
            total = calls
        else:
            if name in counts or calls <= 0:
                raise ValueError(f"Invalid syscall row: {line}")
            counts[name] = calls
    if not counts or total != sum(counts.values()):
        raise ValueError(f"Incomplete strace summary: {path}")
    if counts.get("epoll_ctl", 0) <= 0:
        raise ValueError(f"No epoll control calls in {path}")
    return counts


def run_server(binary, mode, workload, prefix):
    server = subprocess.Popen(
        [*prefix, str(binary), "--profile-server", mode, workload],
        stdout=subprocess.PIPE, text=True, start_new_session=True,
    )
    try:
        with selectors.DefaultSelector() as selector:
            selector.register(server.stdout, selectors.EVENT_READ)
            if not selector.select(TIMEOUT):
                raise TimeoutError(f"{mode} did not bind")
            address = server.stdout.readline().strip()
        if not address.startswith("127.0.0.1:"):
            raise ValueError(f"Invalid server address: {address!r}")
        result = subprocess.run(
            [str(binary), "--profile-client", address, workload],
            capture_output=True, text=True, check=True, timeout=TIMEOUT,
        )
        expected = COUNTS[workload] * MESSAGES
        if result.stdout.strip() != f"completed={expected}":
            raise ValueError(f"Unexpected client completion: {result.stdout!r}")
        if server.wait(timeout=TIMEOUT) != 0:
            raise RuntimeError(f"{mode} server failed")
    finally:
        if server.poll() is None:
            os.killpg(server.pid, signal.SIGKILL)
            server.wait()
        server.stdout.close()


def profile(binary, mode, workload, directory):
    path = directory / f"{mode}-{workload}-strace.txt"
    run_server(binary, mode, workload, ["strace", "-f", "-c", "-o", str(path)])
    return parse_summary(path)


def write_summary(results, output):
    writer = csv.writer(output)
    writer.writerow(["workload", "implementation", "total_echoes", "syscall",
                     "calls", "calls_per_echo"])
    for workload in ("dense", "sparse"):
        total = COUNTS[workload] * (WARMUP + MESSAGES)
        for mode in MODES:
            counts = results[workload, mode]
            for syscall in sorted(counts):
                writer.writerow([workload, mode, total, syscall, counts[syscall],
                                 f"{counts[syscall] / total:.6f}"])


def parse_cpu(path):
    fields = path.read_text().strip().split(",")
    if len(fields) != 4:
        raise ValueError(f"Invalid CPU measurement: {path}")
    user, system = map(float, fields[:2])
    voluntary, involuntary = map(int, fields[2:])
    if (not all(math.isfinite(x) and x >= 0 for x in (user, system))
            or user + system <= 0 or min(voluntary, involuntary) < 0):
        raise ValueError(f"Invalid CPU measurement: {path}")
    return user, system, voluntary, involuntary


def cpu_profile(binary, directory):
    rows = []
    total = COUNTS["cpu"] * (WARMUP + MESSAGES)
    for round_number in range(4):
        for index in (round_number % 2, 1 - round_number % 2):
            mode = MODES[index]
            path = directory / f"{mode}-cpu-{round_number}.txt"
            # GNU time collects child-process CPU usage without ptrace.
            run_server(binary, mode, "cpu",
                       ["/usr/bin/time", "-f", "%U,%S,%w,%c", "-o", str(path)])
            user, system, voluntary, involuntary = parse_cpu(path)
            rows.append((mode, round_number, total, user, system, voluntary, involuntary,
                         (user + system) * 1e9 / total))
    with (directory / "cpu.csv").open("w", newline="") as output:
        writer = csv.writer(output)
        writer.writerow(["implementation", "round", "total_echoes", "user_seconds",
                         "system_seconds", "voluntary_switches", "involuntary_switches",
                         "cpu_ns_per_echo"])
        writer.writerows(rows)
    for mode in MODES:
        median = statistics.median(row[-1] for row in rows if row[0] == mode)
        print(f"{mode}: untraced_server_cpu_ns_per_echo={median:.3f}")


if __name__ == "__main__":
    binary = Path(sys.argv[1]).resolve(strict=True)
    directory = Path(sys.argv[2]).resolve()
    directory.mkdir(parents=True, exist_ok=True)
    results = {(workload, mode): profile(binary, mode, workload, directory)
               for workload in ("dense", "sparse") for mode in MODES}
    with (directory / "syscalls.csv").open("w", newline="") as output:
        write_summary(results, output)
    for (workload, mode), counts in results.items():
        total = COUNTS[workload] * (WARMUP + MESSAGES)
        count = counts["epoll_ctl"]
        print(f"{workload} {mode}: epoll_ctl={count}, calls_per_echo={count / total:.6f}")
    cpu_profile(binary, directory)

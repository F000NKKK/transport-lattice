"""Count Linux server syscalls for an identical TCP echo workload.

The client is a separate, untraced process. The raw strace tables are kept;
traced wall times are deliberately not compared.
"""

import csv
import os
from pathlib import Path
import selectors
import signal
import subprocess
import sys

MODES = ("lattice", "tokio")
TOTAL_ECHOES = 100 * (20 + 100)
MEASURED_ECHOES = 100 * 100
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


def profile(binary, mode, directory):
    path = directory / f"{mode}-strace.txt"
    server = subprocess.Popen(
        ["strace", "-f", "-c", "-o", str(path), str(binary), "--profile-server", mode],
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
            [str(binary), "--profile-client", address],
            capture_output=True, text=True, check=True, timeout=TIMEOUT,
        )
        if result.stdout.strip() != f"completed={MEASURED_ECHOES}":
            raise ValueError(f"Unexpected client completion: {result.stdout!r}")
        if server.wait(timeout=TIMEOUT) != 0:
            raise RuntimeError(f"{mode} server failed")
        return parse_summary(path)
    finally:
        if server.poll() is None:
            os.killpg(server.pid, signal.SIGKILL)
            server.wait()
        server.stdout.close()


def write_summary(results, output):
    writer = csv.writer(output)
    writer.writerow(["implementation", "total_echoes", "syscall", "calls", "calls_per_echo"])
    for mode in MODES:
        counts = results[mode]
        for syscall in sorted(counts):
            writer.writerow([mode, TOTAL_ECHOES, syscall, counts[syscall],
                             f"{counts[syscall] / TOTAL_ECHOES:.6f}"])


if __name__ == "__main__":
    binary = Path(sys.argv[1]).resolve(strict=True)
    directory = Path(sys.argv[2]).resolve()
    directory.mkdir(parents=True, exist_ok=True)
    results = {mode: profile(binary, mode, directory) for mode in MODES}
    with (directory / "syscalls.csv").open("w", newline="") as output:
        write_summary(results, output)
    for mode in MODES:
        count = results[mode]["epoll_ctl"]
        print(f"{mode}: epoll_ctl={count}, calls_per_echo={count / TOTAL_ECHOES:.6f}")

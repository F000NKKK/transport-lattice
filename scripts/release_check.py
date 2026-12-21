#!/usr/bin/env python3
"""Non-publishing release preflight for Transport Lattice."""
import json
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
ORDER = tuple("transport-lattice" + suffix for suffix in (
    "-model", "-platform", "-tcp", "-udp", "-backend-native",
    "-backend-linux", "-backend-darwin", "-backend-windows", "",
))


def run(*args):
    subprocess.run(args, cwd=ROOT, check=True)


def check_order(metadata):
    members = set(metadata["workspace_members"])
    packages = {p["name"]: p for p in metadata["packages"] if p["id"] in members}
    if set(packages) != set(ORDER):
        raise ValueError("Release inventory differs from workspace")
    for index, name in enumerate(ORDER):
        package = packages[name]
        if package["version"] != "0.1.0":
            raise ValueError(f"{name}: unexpected release version")
        for dep in package["dependencies"]:
            if dep["name"] in packages and dep["kind"] != "dev":
                if dep["name"] not in ORDER[:index]:
                    raise ValueError(f"{name}: dependency {dep['name']} must precede it")


def main():
    metadata = json.loads(subprocess.check_output(
        ["cargo", "metadata", "--no-deps", "--format-version", "1"], cwd=ROOT,
    ))
    check_order(metadata)
    run(sys.executable, "scripts/check_architecture.py", "--self-test")
    run(sys.executable, "scripts/check_architecture.py")
    run(sys.executable, "scripts/check_architecture.py", "--resolved")
    run("cargo", "fmt", "--all", "--check")
    run("cargo", "check", "--workspace", "--no-default-features")
    run("cargo", "test", "--workspace", "--all-features")
    run("cargo", "clippy", "--workspace", "--all-targets", "--all-features", "--", "-D", "warnings")
    run("cargo", "doc", "--workspace", "--no-deps")
    for name in ORDER:
        run("cargo", "package", "--list", "-p", name)
    print("Preflight passed; package verification and publication remain separate.")


if __name__ == "__main__":
    main()

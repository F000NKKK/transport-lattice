#!/usr/bin/env python3
"""Non-publishing release preflight for Transport Lattice."""
import json
from pathlib import Path
import subprocess
import sys
import unittest
import tempfile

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


class ReleaseOrderTests(unittest.TestCase):
    def fixture(self):
        return {
            "workspace_members": list(ORDER),
            "packages": [
                {"id": name, "name": name, "version": "0.1.0", "dependencies": []}
                for name in ORDER
            ],
        }

    def test_inventory(self):
        data = self.fixture()
        check_order(data)
        data["packages"].pop()
        with self.assertRaises(ValueError):
            check_order(data)

    def test_version(self):
        data = self.fixture()
        data["packages"][0]["version"] = "0.2.0"
        with self.assertRaises(ValueError):
            check_order(data)

    def test_dependency_order(self):
        data = self.fixture()
        data["packages"][0]["dependencies"].append(
            {"name": ORDER[-1], "kind": None}
        )
        with self.assertRaises(ValueError):
            check_order(data)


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
    with tempfile.TemporaryDirectory(prefix="transport-release-") as directory:
        run("cargo", "package", "--workspace", "--target-dir", directory)
        for name in ORDER:
            archive = Path(directory) / "package" / f"{name}-0.1.0.crate"
            if not archive.is_file():
                raise ValueError(f"Missing package archive: {archive.name}")
    print("Preflight and Cargo package verification passed; nothing published.")


if __name__ == "__main__":
    if sys.argv[1:] == ["--self-test"]:
        unittest.main(argv=[sys.argv[0]])
    elif not sys.argv[1:]:
        main()
    else:
        sys.exit("Usage: release_check.py [--self-test]")

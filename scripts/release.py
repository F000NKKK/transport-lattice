#!/usr/bin/env python3
"""Check or publish one exact Transport Lattice workspace revision (Python 3.11+)."""

import argparse
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
import io
import json
from pathlib import Path, PurePosixPath
import re
import subprocess
import sys
import tarfile
import tempfile
import time
from urllib.error import HTTPError
from urllib.request import Request, urlopen

ROOT = Path(__file__).resolve().parents[1]
REPO = "F000NKKK/transport-lattice"
PACKAGES = (
    "transport-lattice-model", "transport-lattice-platform",
    "transport-lattice-tcp", "transport-lattice-udp",
    "transport-lattice-backend-native", "transport-lattice-backend-linux",
    "transport-lattice-backend-darwin", "transport-lattice-backend-windows",
    "transport-lattice",
)


def run(*args, capture=False, cwd=ROOT, check=True):
    return subprocess.run(
        args, cwd=cwd, check=check, text=True, capture_output=capture,
    )


def output(*args):
    return run(*args, capture=True).stdout.strip()


def check_workspace():
    data = json.loads(output("cargo", "metadata", "--no-deps", "--format-version", "1"))
    packages = {p["name"]: p for p in data["packages"]}
    if packages.keys() != set(PACKAGES):
        raise ValueError(f"workspace packages differ from release order: {sorted(packages)}")
    versions = {p["version"] for p in packages.values()}
    if len(versions) != 1:
        raise ValueError(f"workspace package versions differ: {sorted(versions)}")
    version = versions.pop()
    for i, name in enumerate(PACKAGES):
        for dep in packages[name]["dependencies"]:
            if dep["name"] in packages and dep["kind"] != "dev":
                if dep["name"] not in PACKAGES[:i] or dep["req"] not in (version, f"^{version}", f"={version}"):
                    raise ValueError(f"{name} has unexpected release dependency: {dep['name']} {dep['req']}")
    return version


def release_notes(version):
    changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    heading = re.search(rf"^## \[{re.escape(version)}\](?: - \d{{4}}-\d{{2}}-\d{{2}})?[ \t]*$", changelog, re.M)
    if not heading:
        raise ValueError(f"finalize CHANGELOG.md with a ## [{version}] section before publishing")
    body = changelog[heading.end():]
    body = re.split(r"^(?:## |\[[^\]]+\]:)", body, maxsplit=1, flags=re.M)[0].strip()
    if not body:
        raise ValueError(f"CHANGELOG.md has no notes for {version}")
    return body


def preflight():
    run(sys.executable, "scripts/release_check.py", "--self-test")
    run(sys.executable, "scripts/release_check.py")


def unpack(archive, directory):
    for member in archive:
        path = PurePosixPath(member.name)
        if path.is_absolute() or ".." in path.parts or not path.parts:
            raise ValueError(f"invalid package path: {member.name}")
        target = directory.joinpath(*path.parts)
        if member.isdir():
            target.mkdir(parents=True, exist_ok=True)
        elif member.isfile():
            target.parent.mkdir(parents=True, exist_ok=True)
            with archive.extractfile(member) as src:
                target.write_bytes(src.read())
        else:
            raise ValueError(f"unexpected package entry: {member.name}")


def verify_packages(version, scratch):
    target = scratch / "target"
    run("cargo", "package", "--workspace", "--offline", "--allow-dirty", "--target-dir", str(target))
    sources = scratch / "sources"
    mapping = {}
    for package in PACKAGES:
        file = target / "package" / f"{package}-{version}.crate"
        with tarfile.open(file, "r:gz") as archive:
            unpack(archive, sources)
        source = sources / f"{package}-{version}"
        if not (source / "Cargo.toml").is_file():
            raise ValueError(f"{file.name} lacks Cargo.toml")
        mapping[package] = source
        print(f"Verified files in {file.name}", flush=True)

    readmes = []
    readmes.extend(("transport-lattice", ROOT / name) for name in ("README.md", "README.ru.md"))
    for index, (package, path) in enumerate(readmes):
        consumer = scratch / f"consumer-{index}"
        (consumer / "src").mkdir(parents=True)
        (consumer / "Cargo.toml").write_text(
            "[package]\nname = \"transport-lattice-release-smoke\"\nversion = \"0.0.0\"\nedition = \"2024\"\n"
            f'[dependencies]\n{package} = {{ version = "={version}", default-features = false }}\n[patch.crates-io]\n'
            + "".join(f'{name} = {{ path = {json.dumps(str(source))} }}\n' for name, source in mapping.items()),
            encoding="utf-8",
        )
        examples = re.findall(r"^\x60\x60\x60rust\r?\n(.*?)^\x60\x60\x60[ \t]*$", path.read_text(encoding="utf-8"), re.M | re.S)
        if not examples:
            raise ValueError(f"{path} needs a runnable Rust Quick Start")
        for number, code in enumerate(examples, 1):
            if not re.search(r"\bfn\s+main\s*\(", code):
                code = f"fn main() {{\n{code}\n}}\n"
            (consumer / "src" / "main.rs").write_text(code, encoding="utf-8")
            print(f"Checking {path} example {number}", flush=True)
            run("cargo", "run", "--offline", "--target-dir", str(target), cwd=consumer)


def check_checkout(expected):
    if not re.fullmatch(r"[a-f0-9]{40}", expected):
        raise ValueError("--expect must be a full lowercase Git SHA")
    if output("git", "rev-parse", "HEAD") != expected or output("git", "status", "--porcelain"):
        raise ValueError("publication requires a clean checkout at the exact --expect commit")
    origin = output("git", "remote", "get-url", "origin")
    if origin not in (f"https://github.com/{REPO}.git", f"https://github.com/{REPO}", f"git@github.com:{REPO}.git"):
        raise ValueError(f"origin must point to github.com/{REPO}")
    remote = output("git", "ls-remote", "--refs", "origin", "refs/heads/main")
    if not remote or remote.split()[0] != expected:
        raise ValueError("--expect must match origin/main")


def published_from(name, version):
    request = Request(
        f"https://static.crates.io/crates/{name}/{name}-{version}.crate",
        headers={"User-Agent": "transport-lattice-release (github.com/F000NKKK/transport-lattice)"},
    )
    try:
        with urlopen(request, timeout=30) as response:
            data = response.read()
    except HTTPError as exc:
        # The static CDN can answer 403 for objects that do not exist; verify
        # absence against the registry index instead of interpreting two errors alike.
        if exc.code not in (403, 404):
            raise
        index = Request(f"https://index.crates.io/{name[:2]}/{name[2:4]}/{name}", headers=request.headers)
        try:
            with urlopen(index, timeout=30) as response:
                rows = response.read().splitlines()
        except HTTPError as index_error:
            if index_error.code == 404:
                return None
            raise
        if not any(json.loads(row)["vers"] == version for row in rows):
            return None
        data = wait_for_archive(request, name, version, exc.headers)
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as archive:
        vcs = f"{name}-{version}/.cargo_vcs_info.json"
        with archive.extractfile(vcs) as entry:
            info = json.load(entry)["git"]
    if info.get("dirty", False):
        raise ValueError(f"{name} {version} was published from dirty sources")
    return info["sha1"]


def wait_for_archive(request, name, version, headers=None):
    """Retry only archives whose version is already confirmed in the index."""
    delay = retry_after_delay(headers.get("Retry-After") if headers else None)
    if delay is None:
        delay = 5
    for attempt in range(6):
        if delay > 3600:
            raise RuntimeError("Retry-After exceeds one-hour retry budget")
        time.sleep(delay)
        try:
            with urlopen(request, timeout=30) as response:
                return response.read()
        except HTTPError as exc:
            if exc.code not in (403, 404, 429, 503) or attempt == 5:
                raise RuntimeError(
                    f"{name} {version}: indexed archive unavailable"
                ) from exc
            delay = retry_after_delay(exc.headers.get("Retry-After") if exc.headers else None)
            if delay is None:
                delay = min(5 * 2 ** (attempt + 1), 60)
            if delay > 3600:
                raise RuntimeError("Retry-After exceeds one-hour retry budget") from exc


def retry_after_delay(value, now=None):
    """Parse HTTP Retry-After delta-seconds or HTTP-date."""
    if not value:
        return None
    value = value.strip()
    if re.fullmatch(r"[0-9]+", value):
        return max(1, int(value))
    try:
        deadline = parsedate_to_datetime(value)
        if deadline.tzinfo is None:
            return None
        now = now or datetime.now(timezone.utc)
        return max(1, int((deadline - now).total_seconds()) + 1)
    except (ValueError, TypeError, OverflowError):
        return None


def retry_delay(message, attempt, now=None):
    if "429 Too Many Requests" not in message and "status 429" not in message:
        return None
    match = re.search(r"try again after (.+? GMT)", message, re.I)
    if match:
        try:
            deadline = parsedate_to_datetime(match.group(1))
            now = now or datetime.now(timezone.utc)
            return max(2, int((deadline - now).total_seconds()) + 2)
        except (ValueError, TypeError):
            pass
    return min(60 * 2 ** (attempt - 1), 600)


def publish_package(name, version, expected):
    for attempt in range(1, 9):
        known = published_from(name, version)
        if known == expected:
            print(f"Already published from {expected[:7]}: {name} {version}", flush=True)
            return
        if known is not None:
            raise ValueError(f"{name} {version} was published from {known}, not {expected}; do not mix revisions")
        result = run("cargo", "publish", "--registry", "crates-io", "-p", name, capture=True, check=False)
        if result.stdout:
            print(result.stdout, end="", flush=True)
        if result.stderr:
            print(result.stderr, end="", file=sys.stderr, flush=True)
        if result.returncode == 0:
            for poll in range(6):
                known = published_from(name, version)
                if known == expected:
                    return
                if known is not None:
                    raise ValueError(f"{name}: published revision differs from {expected}")
                if poll < 5:
                    time.sleep(min(5 * 2 ** poll, 60))
            raise RuntimeError(f"Cannot verify {name}; rerun the same release command")
        delay = retry_delay(result.stderr, attempt)
        if delay is None or delay > 3600 or attempt == 8:
            raise RuntimeError(f"Cargo could not publish {name}; rerun the same command after resolving the error")
        print(f"crates.io rate limit: retrying {name} in {delay}s (attempt {attempt + 1}/8)", flush=True)
        time.sleep(delay)


def tag_target(tag):
    rows = output("git", "ls-remote", "origin", f"refs/tags/{tag}", f"refs/tags/{tag}^{{}}")
    if not rows:
        return None
    refs = {ref: sha for sha, ref in map(str.split, rows.splitlines())}
    return refs.get(f"refs/tags/{tag}^{{}}", refs.get(f"refs/tags/{tag}"))


def publish(version, expected, notes, scratch):
    tag = f"v.{version}"
    run("gh", "auth", "status", "--hostname", "github.com")
    if tag_target(tag) not in (None, expected):
        raise ValueError(f"remote tag {tag} points to a different commit")
    # Reject an incompatible partial release before uploading another package.
    for name in PACKAGES:
        known = published_from(name, version)
        if known not in (None, expected):
            raise ValueError(f"{name} {version} was published from {known}, not {expected}; do not mix revisions")
    for name in PACKAGES:
        publish_package(name, version, expected)
    for name in PACKAGES:
        if published_from(name, version) != expected:
            raise RuntimeError(f"cannot yet verify published {name} {version}; rerun the same command")
    if tag_target(tag) is None:
        run("git", "push", "origin", f"{expected}:refs/tags/{tag}")
    if tag_target(tag) != expected:
        raise ValueError(f"remote tag {tag} does not match the published revision")
    release = run("gh", "api", f"repos/{REPO}/releases/tags/{tag}", capture=True, check=False)
    if release.returncode == 0:
        print(json.loads(release.stdout)["html_url"])
    elif re.search(r"\bHTTP 404\b", release.stderr):
        path = scratch / "notes.md"
        path.write_text(notes + "\n", encoding="utf-8")
        run("gh", "release", "create", tag, "--repo", REPO, "--verify-tag", "--title", tag, "--notes-file", str(path))
    else:
        raise RuntimeError(release.stderr.strip() or "could not query the GitHub release")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--check", action="store_true", help="check the workspace and packaged Quick Start without publishing")
    mode.add_argument("--publish", action="store_true", help="publish verified package archives, then tag and create a GitHub release")
    parser.add_argument("--expect", help="full HEAD SHA of the committed release on origin/main")
    args = parser.parse_args()
    if args.publish != bool(args.expect):
        parser.error("--publish requires --expect; --check does not accept it")
    try:
        if args.publish:
            check_checkout(args.expect)
        version = check_workspace()
        notes = release_notes(version)
        preflight()
        with tempfile.TemporaryDirectory(prefix="transport-lattice-release-") as directory:
            scratch = Path(directory)
            verify_packages(version, scratch)
            if args.publish:
                check_checkout(args.expect)
                publish(version, args.expect, notes, scratch)
        print(f"{'Published' if args.publish else 'Checked'} Transport Lattice {version}")
    except (OSError, RuntimeError, ValueError, KeyError, tarfile.TarError, subprocess.CalledProcessError) as exc:
        print(f"Release failed: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())

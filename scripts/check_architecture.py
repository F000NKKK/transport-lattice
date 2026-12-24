#!/usr/bin/env python3
"""Check declared dependency and feature boundaries without resolving packages."""
import argparse
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
FACADE = "transport-lattice"
MODEL = FACADE + "-model"
TCP = FACADE + "-tcp"
UDP = FACADE + "-udp"
PLATFORM = FACADE + "-platform"
NATIVE = FACADE + "-backend-native"
ASYNC = "async-lattice"
FOUNDATION_VERSION = "0.5.0"
ASYNC_REQUIREMENT = f"={FOUNDATION_VERSION}"
REGISTRY_SOURCE = "registry+https://github.com/rust-lang/crates.io-index"
BACKENDS = {
    "linux": FACADE + "-backend-linux",
    "macos": FACADE + "-backend-darwin",
    "windows": FACADE + "-backend-windows",
}


def target(os):
    return f'cfg(target_os = "{os}")'


def edge(name, cfg=None, optional=False, kind="normal"):
    return name, cfg, optional, kind


POLICY = {
    MODEL: {edge("ip-lattice-model")},
    TCP: {edge(MODEL), edge("ip-lattice-model")},
    UDP: {edge(MODEL), edge("ip-lattice-model")},
    PLATFORM: {edge(ASYNC), edge("cap-potentia-core")},
    NATIVE: {edge(PLATFORM), *(edge(ASYNC, target(os)) for os in BACKENDS),
             *(edge("libc", target(os)) for os in ("linux", "macos"))},
    FACADE: {*(edge(name) for name in (MODEL, TCP, UDP, PLATFORM)),
             *(edge(name, target(os), True) for os, name in BACKENDS.items())},
    **{name: {edge(NATIVE, target(os))} for os, name in BACKENDS.items()},
    BACKENDS['windows']: {edge(NATIVE, target('windows')), edge(PLATFORM, target('windows'))},
    BACKENDS['macos']: {edge(NATIVE, target('macos')), edge(PLATFORM, target('macos'))},
    BACKENDS['linux']: {edge(NATIVE, target('linux')), edge(PLATFORM, target('linux')), edge('libc', target('linux'))},
}
FEATURES = {
    PLATFORM: {os: {f"{ASYNC}/{os}"} for os in BACKENDS},
    FACADE: {"native": set(BACKENDS),
             **{os: {f"dep:{name}", f"{PLATFORM}/{os}"}
                for os, name in BACKENDS.items()}},
}
DEP_FEATURES = {(NATIVE, edge(ASYNC, target(os))): {os} for os in BACKENDS}
NO_DEFAULTS = {(PLATFORM, edge('cap-potentia-core'))}


def violations(metadata):
    members = set(metadata["workspace_members"])
    packages = [p for p in metadata["packages"] if p["id"] in members]
    by_name = {p["name"]: p for p in packages}
    errors = []
    if len(by_name) != len(packages) or len(packages) != len(members):
        errors.append("workspace package identities are missing or ambiguous")
    for name in sorted(POLICY.keys() - by_name.keys()):
        errors.append(f"{name}: expected workspace member missing")
    for name in sorted(by_name.keys() - POLICY.keys()):
        errors.append(f"{name}: new workspace member needs boundary review")
    for name, package in sorted(by_name.items()):
        if name not in POLICY:
            continue
        seen = set()
        for dep in package["dependencies"]:
            other = dep["name"]
            key = edge(other, dep["target"], dep["optional"], dep["kind"] or "normal")
            if key not in POLICY[name]:
                errors.append(f"{name}: forbidden dependency {key!r} ({dep['kind']})")
                continue
            if key in seen:
                errors.append(f"{name}: duplicate dependency {key!r}")
            seen.add(key)
            if other in POLICY:
                if other not in by_name:
                    errors.append(f"{name}: missing workspace target {other}")
                else:
                    expected = Path(by_name[other]["manifest_path"]).parent
                    actual = dep.get("path")
                    if actual is None or Path(actual).resolve() != expected.resolve():
                        errors.append(f"{name}: {other} must refer to its workspace member")
            if other == ASYNC:
                if (dep.get("source") != REGISTRY_SOURCE
                        or dep.get("req") != ASYNC_REQUIREMENT
                        or dep.get("path") is not None
                        or dep.get("registry") is not None):
                    errors.append(f"{name}: Async must use the canonical crates.io {FOUNDATION_VERSION} release")
            if other == "cap-potentia-core":
                if (dep.get("source") != REGISTRY_SOURCE or dep.get("req") != "=0.1.0"
                        or dep.get("path") is not None or dep.get("registry") is not None):
                    errors.append(f"{name}: Cap Potentia must use canonical crates.io 0.1.0")
            if other == "ip-lattice-model":
                if (dep.get("source") != REGISTRY_SOURCE or dep.get("req") != "=0.3.0"
                        or dep.get("path") is not None or dep.get("registry") is not None):
                    errors.append(f"{name}: IP Model must use canonical crates.io 0.3.0")
            expected = DEP_FEATURES.get((name, key), set())
            if set(dep["features"]) != expected:
                errors.append(f"{name}: unexpected feature requests on {other}")
            if dep["uses_default_features"] != ((name, key) not in NO_DEFAULTS):
                errors.append(f"{name}: unexpected default feature policy on {other}")
        for key in sorted(POLICY[name] - seen, key=repr):
            errors.append(f"{name}: required dependency declaration missing: {key!r}")
        actual = {key: set(value) for key, value in package["features"].items()}
        if not actual.get("default"):
            actual.pop("default", None)
        expected = FEATURES.get(name, {})
        for feature in sorted(actual.keys() | expected.keys()):
            if actual.get(feature) != expected.get(feature):
                errors.append(f"{name}: feature {feature!r} differs from policy")
    return errors


def resolved_violations(metadata):
    """Check canonical published IP, Async and Materia foundations."""
    errors = []
    by_name = {}
    for package in metadata["packages"]:
        name = package["name"]
        if name == "ip-lattice" or name.startswith("ip-lattice-"):
            version = "0.3.0"
        elif (name == ASYNC or name.startswith(ASYNC + "-")
              or name == "mem-materia" or name.startswith("mem-materia-")):
            version = FOUNDATION_VERSION
        else:
            continue
        by_name.setdefault(name, []).append(package)
        if package["version"] != version or package["source"] != REGISTRY_SOURCE:
            errors.append(f"{name}: expected registry {version}, got {package['id']}")
    for name in sorted({ASYNC, ASYNC + "-core", "mem-materia-core", "ip-lattice-model"} - by_name.keys()):
        errors.append(f"{name}: missing resolved foundation")
    for name, packages in sorted(by_name.items()):
        if len(packages) != 1:
            errors.append(f"{name}: multiple resolved identities")
    return errors


def resolved_fixture():
    return {"packages": [
        {"name": name, "version": FOUNDATION_VERSION, "source": REGISTRY_SOURCE,
         "id": name + "@" + FOUNDATION_VERSION}
        for name in (ASYNC, ASYNC + "-core", "mem-materia-core")
    ] + [{"name": "ip-lattice-model", "version": "0.3.0", "source": REGISTRY_SOURCE,
          "id": "ip-lattice-model@0.3.0"}]}


def fixture():
    packages = [
        {
            "id": name, "name": name,
            "manifest_path": str(ROOT / "crates" / name / "Cargo.toml"),
            "dependencies": [
                {"name": dep, "kind": None if kind == "normal" else kind, "optional": opt, "target": cfg,
                 "features": sorted(DEP_FEATURES.get((name, edge(dep, cfg, opt, kind)), set())),
                 "uses_default_features": (name, edge(dep, cfg, opt, kind)) not in NO_DEFAULTS,
                 "path": str(ROOT / "crates" / dep) if dep in POLICY else None,
                 "source": REGISTRY_SOURCE if dep in (ASYNC, "ip-lattice-model", "cap-potentia-core") else None,
                 "req": ASYNC_REQUIREMENT if dep == ASYNC else "=0.3.0" if dep == "ip-lattice-model" else "=0.1.0" if dep == "cap-potentia-core" else "*",
                 "registry": None}
                for dep, cfg, opt, kind in sorted(edges, key=repr)
            ],
            "features": {key: sorted(value)
                         for key, value in FEATURES.get(name, {}).items()},
        }
        for name, edges in POLICY.items()
    ]
    return {"workspace_members": list(POLICY), "packages": packages}


class BoundaryTests(unittest.TestCase):
    def setUp(self):
        self.data = fixture()

    def package(self, name):
        return next(p for p in self.data["packages"] if p["name"] == name)

    def dependency(self, name, other):
        return next(d for d in self.package(name)["dependencies"] if d["name"] == other)

    def test_allowed(self):
        self.package(FACADE)["features"]["default"] = []
        self.assertEqual(violations(self.data), [])

    def test_model_external_dependency(self):
        self.package(MODEL)["dependencies"].append({
            "name": "async-lattice", "kind": None, "optional": True, "target": None,
        })
        self.assertTrue(any("forbidden" in e for e in violations(self.data)))

    def test_platform_reverse_edge(self):
        self.package(PLATFORM)["dependencies"].append({
            "name": FACADE, "kind": None, "optional": False, "target": None,
        })
        self.assertTrue(any("forbidden" in e for e in violations(self.data)))

    def test_build_and_dev_require_review(self):
        for kind in ("build", "dev"):
            with self.subTest(kind=kind):
                data = fixture()
                next(p for p in data["packages"] if p["name"] == MODEL)["dependencies"].append({
                    "name": "libc", "kind": kind, "optional": False, "target": None,
                })
                self.assertTrue(any("forbidden" in e for e in violations(data)))

    def test_external_shadow(self):
        self.dependency(FACADE, MODEL)["path"] = None
        self.assertTrue(any("workspace member" in e for e in violations(self.data)))

    def test_missing_edge(self):
        self.package(PLATFORM)["dependencies"].clear()
        self.assertTrue(any("declaration missing" in e for e in violations(self.data)))

    def test_default_features(self):
        self.package(FACADE)["features"]["default"] = ["linux"]
        self.assertTrue(any("feature 'default'" in e for e in violations(self.data)))

    def test_new_feature(self):
        self.package(FACADE)["features"]["unreviewed"] = ["linux"]
        self.assertTrue(any("feature 'unreviewed'" in e for e in violations(self.data)))

    def test_dependency_features(self):
        self.dependency(FACADE, MODEL)["features"] = ["extra"]
        self.assertTrue(any("feature requests" in e for e in violations(self.data)))

    def test_unknown_member(self):
        self.data["packages"].append({"id": "extra", "name": "extra"})
        self.data["workspace_members"].append("extra")
        self.assertTrue(any("boundary review" in e for e in violations(self.data)))

    def test_tcp_udp_independent(self):
        for codec in (TCP, UDP):
            with self.subTest(codec=codec):
                self.package(codec)["dependencies"].append({
                    "name": UDP if codec == TCP else TCP, "kind": None, "optional": False, "target": None,
                })
                self.assertTrue(any("forbidden" in e for e in violations(self.data)))

    def test_native_target(self):
        self.dependency(BACKENDS["linux"], NATIVE)["target"] = None
        self.assertTrue(any("forbidden" in e for e in violations(self.data)))

    def test_native_optional(self):
        self.dependency(FACADE, BACKENDS["linux"])["optional"] = False
        self.assertTrue(any("forbidden" in e for e in violations(self.data)))

    def test_async_target_feature(self):
        dep = next(d for d in self.package(NATIVE)["dependencies"]
                   if d["name"] == ASYNC and d["target"] == target("linux"))
        dep["features"] = ["windows"]
        self.assertTrue(any("feature requests" in e for e in violations(self.data)))

    def test_async_registry_release(self):
        for field, value in (
            ("source", "git+https://github.com/F000NKKK/async-lattice"),
            ("source", "registry+https://example.invalid/index"),
            ("req", "^0.3.0"),
            ("req", "=0.1.0"),
            ("req", "^0.5.0"),
            ("path", "/tmp/async-lattice"),
            ("registry", "https://example.invalid/index"),
        ):
            with self.subTest(field=field, value=value):
                data = fixture()
                platform = next(p for p in data["packages"] if p["name"] == PLATFORM)
                next(d for d in platform["dependencies"] if d["name"] == ASYNC)[field] = value
                self.assertTrue(any("canonical crates.io" in e for e in violations(data)))

    def test_resolved_foundations(self):
        self.assertEqual(resolved_violations(resolved_fixture()), [])
        for field, value in (("version", "0.3.0"), ("source", None)):
            with self.subTest(field=field):
                data = resolved_fixture()
                data["packages"][1][field] = value
                self.assertTrue(resolved_violations(data))

    def test_resolved_duplicate_and_missing_foundation(self):
        data = resolved_fixture()
        data["packages"].append(dict(data["packages"][0]))
        self.assertTrue(any("multiple resolved identities" in e for e in resolved_violations(data)))
        data["packages"].pop(2)
        self.assertTrue(any("missing resolved foundation" in e for e in resolved_violations(data)))

    def test_ip_registry_identity(self):
        data = resolved_fixture()
        ip = next(p for p in data["packages"] if p["name"] == "ip-lattice-model")
        data["packages"].append(dict(ip, source="git+https://github.com/F000NKKK/ip-lattice"))
        errors = resolved_violations(data)
        self.assertTrue(any("expected registry 0.3.0" in e for e in errors))
        self.assertTrue(any("multiple resolved identities" in e for e in errors))
        self.dependency(MODEL, "ip-lattice-model")["req"] = "^0.3.0"
        self.assertTrue(any("IP Model must use canonical" in e for e in violations(self.data)))

    def test_native_selector(self):
        self.package(FACADE)["features"]["native"].remove("macos")
        self.assertTrue(any("feature 'native'" in e for e in violations(self.data)))



def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--self-test", action="store_true")
    parser.add_argument("--resolved", action="store_true")
    args = parser.parse_args()
    if args.self_test:
        suite = unittest.defaultTestLoader.loadTestsFromTestCase(BoundaryTests)
        return 0 if unittest.TextTestRunner(verbosity=2).run(suite).wasSuccessful() else 1
    flags = ["--all-features"] if args.resolved else ["--no-deps"]
    metadata = json.loads(subprocess.check_output(
        ["cargo", "metadata", "--format-version", "1", *flags],
        cwd=ROOT, text=True,
    ))
    errors = resolved_violations(metadata) if args.resolved else violations(metadata)
    if errors:
        print("\n".join(errors), file=sys.stderr)
        return 1
    if args.resolved:
        print(f"Resolved foundation identities verified at {FOUNDATION_VERSION}.")
    else:
        print(f"Architecture boundaries verified for {len(POLICY)} workspace crates.")
    return 0


if __name__ == "__main__":
    sys.exit(main())

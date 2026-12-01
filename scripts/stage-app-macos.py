#!/usr/bin/env python3
"""Verify the installer and updater contain the same sealed Apple silicon app."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import plistlib
import re
import shutil
import subprocess
import tarfile
import tempfile

PRODUCTS = {
    "bestdose": ("BestDose", "org.lapkb.bestdose", "bestdose"),
    "bdautodial": ("BDautodial", "com.bdautodial.desktop", "bdautodial"),
}
MAX_PACKAGE_BYTES = 256 * 1024 * 1024


def run(*args):
    return subprocess.check_output(args, stderr=subprocess.STDOUT).decode()


def fingerprint(app, identifier, executable, version):
    info = plistlib.loads((app / "Contents/Info.plist").read_bytes())
    if (info["CFBundleIdentifier"], info["CFBundleExecutable"], info["CFBundleShortVersionString"]) != (
        identifier, executable, version
    ):
        raise ValueError(f"{app.name} contains the wrong bundle identity or version")
    binary = app / "Contents/MacOS" / executable
    if run("/usr/bin/lipo", "-archs", binary).strip() != "arm64":
        raise ValueError("The packaged application is not Apple silicon")
    run("/usr/bin/codesign", "--verify", "--deep", "--strict", app)
    details = run("/usr/bin/codesign", "-dv", "--verbose=4", app)
    cdhash = re.search(r"^CDHash=([0-9a-f]+)$", details, re.M)
    if "Signature=adhoc" not in details.splitlines() or cdhash is None:
        raise ValueError("The packaged application lacks its required ad-hoc seal")
    return cdhash[1]


def stage(app, version, commit, run_id, attempt, bundle, output):
    name, identifier, executable = PRODUCTS[app]
    archives = list((bundle / "dmg").glob("*.dmg"))
    if len(archives) != 1:
        raise ValueError("Expected exactly one DMG from the tagged build")
    dmg, updater = archives[0], bundle / "macos" / f"{name}.app.tar.gz"
    for file in (dmg, updater):
        if file.is_symlink() or not file.is_file() or not 0 < file.stat().st_size <= MAX_PACKAGE_BYTES:
            raise ValueError(f"Missing, unsafe or oversized macOS package: {file.name}")
    with tempfile.TemporaryDirectory(prefix="lapkb-mac-proof-") as directory:
        root = Path(directory)
        mount, extracted = root / "mount", root / "tar"
        mount.mkdir()
        extracted.mkdir()
        run("/usr/bin/hdiutil", "verify", dmg)
        run("/usr/bin/hdiutil", "attach", "-readonly", "-nobrowse", "-mountpoint", mount, dmg)
        try:
            if [path.name for path in mount.glob("*.app")] != [f"{name}.app"]:
                raise ValueError("The DMG does not contain exactly the expected app")
            disk_hash = fingerprint(mount / f"{name}.app", identifier, executable, version)
        finally:
            run("/usr/bin/hdiutil", "detach", mount)
        with tarfile.open(updater, "r:gz") as archive:
            members = archive.getmembers()
            if (not members or len(members) > 10_000
                    or sum(member.size for member in members) > 1024**3
                    or any(Path(member.name).parts[:1] != (f"{name}.app",) for member in members)):
                raise ValueError("Unexpected updater archive inventory")
            archive.extractall(extracted, members=members, filter="data")
        if fingerprint(extracted / f"{name}.app", identifier, executable, version) != disk_hash:
            raise ValueError("The installer and updater do not contain the same sealed app")

    output.mkdir(mode=0o700)
    artifacts = []
    for path, leaf in ((dmg, f"{app}.dmg"), (updater, f"{app}.app.tar.gz")):
        target = output / leaf
        shutil.copyfile(path, target)
        with target.open("rb") as stream:
            digest = hashlib.file_digest(stream, "sha256").hexdigest()
        artifacts.append({"filename": leaf, "size": target.stat().st_size, "sha256": digest})
    proof = {
        "schema": "lapkb-macos-package-v1", "app": app, "target": "darwin-aarch64",
        "version": version, "sourceCommit": commit,
        "build": {"runId": run_id, "runAttempt": attempt, "profile": "public-staging"},
        "packageIdentity": {"bundleIdentifier": identifier, "displayName": name,
                            "executable": executable, "architecture": "aarch64", "version": version},
        "checks": ["ad-hoc seal", "read-only DMG and updater tar match"],
        "artifacts": artifacts, "updater": f"{app}.app.tar.gz",
    }
    (output / "macos-package.json").write_text(json.dumps(proof, sort_keys=True) + "\n")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("app", choices=PRODUCTS)
    parser.add_argument("bundle", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    version = os.environ["RELEASE_VERSION"]
    source, run_id = os.environ["GITHUB_SHA"], os.environ["GITHUB_RUN_ID"]
    attempt = int(os.environ["GITHUB_RUN_ATTEMPT"])
    if (not re.fullmatch(r"(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)", version)
            or not re.fullmatch("[a-f0-9]{40}", source) or not run_id.isascii()
            or not run_id.isdecimal() or not 0 < attempt <= 9999):
        raise SystemExit("Invalid release build identity")
    stage(args.app, version, source, run_id, attempt, args.bundle, args.output)


if __name__ == "__main__":
    main()

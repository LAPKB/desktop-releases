#!/usr/bin/env python3
"""Check that the tag names a coherent version on the app's main history."""
import argparse
import json
import os
from pathlib import Path
import re
import subprocess
import tomllib

PRODUCTS = {"bestdose": "LAPKB/BestDose", "bdautodial": "LAPKB/BDautodial"}


def git(*args):
    return subprocess.check_output(["git", *args], text=True).strip()


def validate(app):
    if os.environ.get("GITHUB_REPOSITORY") != PRODUCTS[app]:
        raise ValueError("This release workflow belongs to the canonical app repository")
    tag = os.environ.get("GITHUB_REF", "")
    match = re.fullmatch(r"refs/tags/v((?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*))", tag)
    if not match:
        raise ValueError("Use a vMAJOR.MINOR.PATCH tag from main")
    version = match[1]
    head = git("rev-parse", "HEAD")
    if git("rev-parse", f"{tag}^{{commit}}") != head or head != os.environ["GITHUB_SHA"]:
        raise ValueError("The tag and checked-out commit do not match this workflow run")
    if head not in git("rev-list", "--first-parent", "origin/main").splitlines():
        raise ValueError("The tagged commit must be on main's first-parent history")
    package = json.loads(Path("package.json").read_text())
    native = tomllib.loads(Path("src-tauri/Cargo.toml").read_text())["package"]
    lock = tomllib.loads(Path("src-tauri/Cargo.lock").read_text())
    desktop = json.loads(Path("src-tauri/tauri.conf.json").read_text())
    versions = {
        "package.json": package["version"], "Cargo.toml": native["version"],
        "Cargo.lock": [record["version"] for record in lock["package"] if record["name"] == native["name"]],
    }
    # BestDose gets its bundle version from Cargo. BDautodial declares it explicitly.
    if "version" in desktop:
        versions["tauri.conf.json"] = desktop["version"]
    if versions.pop("Cargo.lock") != [version] or any(value != version for value in versions.values()):
        raise ValueError(f"{version} must match package.json, Cargo.toml, Cargo.lock and any explicit Tauri version")
    if app == "bestdose" and not Path("RELEASE_NOTES.md").read_text().strip():
        raise ValueError("BestDose requires release notes for its version tag")
    return version


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("app", choices=PRODUCTS)
    args = parser.parse_args()
    try:
        version = validate(args.app)
    except (OSError, KeyError, ValueError, subprocess.CalledProcessError) as error:
        raise SystemExit(f"Release validation failed: {error}") from None
    with open(os.environ["GITHUB_OUTPUT"], "a") as out:
        out.write(f"version={version}\n")


if __name__ == "__main__":
    main()

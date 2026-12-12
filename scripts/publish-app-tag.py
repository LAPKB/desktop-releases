#!/usr/bin/env python3
"""Publish a qualified product tag with the installed Hermes client."""
import argparse
import fcntl
import hashlib
import json
import os
from html.parser import HTMLParser
from pathlib import Path
import re
import shutil
import stat
import sys
import tempfile
from urllib.parse import urljoin

WINDOWS_ONLY = {"papir": "LAPKB/Pmetrics-Papir", "checkerboard": "LAPKB/Checkerboard"}
PRODUCTS = {"bestdose": "LAPKB/BestDose", "bdautodial": "LAPKB/BDautodial", **WINDOWS_ONLY}
RELEASE_BRANCH = "release/desktop-2.0.0"
TARGETS = ("darwin-aarch64", "windows-x86_64")
VERSION = r"(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)"


def load_tooling():
    location = Path.home() / "lapkb-publisher"
    settings = json.loads((location / "env.json").read_text())
    os.environ.update(settings)
    project_host = Path(__file__).resolve().parents[1] / "host"
    sys.path[:0] = [str(location / "scripts"), str(project_host)]
    # The installed client imports the exact validation contract used by Hermes.
    import publish_artifact
    return publish_artifact


def plan_for(app, version, windows_run=None, windows_attempt=None):
    plan = {
        "app": app, "version": version, "repository": PRODUCTS[app], "branch": "main",
        "source": os.environ["GITHUB_SHA"], "producerRun": int(os.environ["GITHUB_RUN_ID"]),
        "producerAttempt": int(os.environ["GITHUB_RUN_ATTEMPT"]),
    }
    if (not re.fullmatch(VERSION, version) or not re.fullmatch(r"[a-f0-9]{40}", plan["source"])
            or plan["producerRun"] <= 0 or not 1 <= plan["producerAttempt"] <= 9999):
        raise ValueError("Invalid tagged release identity")
    if app in WINDOWS_ONLY:
        if (type(windows_run) is not int or not 1 <= windows_run < 10**20
                or type(windows_attempt) is not int or not 1 <= windows_attempt <= 1000
                or windows_run == plan["producerRun"]):
            raise ValueError("Select the Windows build run and attempt, separate from the tag run")
        plan.update(branch=RELEASE_BRANCH, verifiedWindowsOnly=True,
                    producerRun=windows_run, producerAttempt=windows_attempt)
    elif windows_run is not None or windows_attempt is not None:
        raise ValueError("A paired release requires both packages from the tag run")
    return plan


def private_dir(directory):
    directory.mkdir(mode=0o700, exist_ok=True)
    metadata = directory.lstat()
    if not (stat.S_ISDIR(metadata.st_mode) and metadata.st_uid == os.getuid()
            and stat.S_IMODE(metadata.st_mode) == 0o700 and directory.resolve() == directory):
        raise ValueError("The release retry directory must be private and runner-owned")
    return directory


class DownloadLinks(HTMLParser):
    def __init__(self):
        super().__init__()
        self.links = set()

    def handle_starttag(self, name, attributes):
        if name == "a":
            href = dict(attributes).get("href")
            if href:
                self.links.add(href)


def verify_links(client, policy, app, result, release):
    page = policy.origin + "/downloads/"
    catalog = json.loads(client._fetch_exact(page + "catalog.json", policy, 4 * 1024**2))
    if catalog.get("schema") != "lapkb-downloads-v1":
        raise ValueError("Hermes is missing the expected public catalog")
    channel = catalog["apps"][app]["channels"]["stable"]
    parser = DownloadLinks()
    parser.feed(client._fetch_exact(page, policy, 4 * 1024**2).decode("utf-8"))
    links = {urljoin(page, href) for href in parser.links}
    prefix = f"{page}{app}/stable/"
    installers = []
    feed = result["feed"]
    for target, receipt in release["receipt"]["targets"].items():
        record = channel["targets"][target]
        expected = set(receipt["roles"]["installer"])
        if (record["version"], record["feed"], record["distribution"]) != (
            result["version"], feed, "signed"
        ) or set(record["files"]) != expected:
            raise ValueError("Hermes catalog does not select the new signed installers")
        for item in receipt["artifacts"]:
            if item["name"] in expected:
                details = channel["files"][item["name"]]
                if (details["sha256"], details["size"]) != (item["sha256"], item["size"]):
                    raise ValueError("Hermes catalog installer hash or size differs")
                if prefix + item["name"] not in links:
                    raise ValueError("Hermes downloads page does not link the signed installer")
                installers.append(prefix + item["name"])
    return {"downloads": page, "feed": prefix + feed, "installers": sorted(installers)}


def verify_mac_only_release(client, policy, verifier, app, version, *, expected_source=None):
    """Match the current feed to the retained, independently published Mac update."""
    contract = client.contract
    root = Path.home() / "lapkb-publisher" / "verified-mac" / app / version
    if not root.is_dir() or root.resolve() != root:
        raise ValueError("Missing prior standalone Mac release evidence")
    raw = contract._read_regular(root / "automation.json", 2 * 1024**2, "Mac release metadata")
    meta = contract.strict_json(raw, 2 * 1024**2, "Mac release metadata")
    plan = meta["plan"]
    if (meta["schema"] != "lapkb-automatic-release-bundle-v1" or plan.get("verifiedMacOnly") is not True
            or set(meta["bundles"]) != {"macos-arm64"} or plan["app"] != app or plan["version"] != version
            or plan["repository"] != PRODUCTS[app]
            or plan["branch"] != (RELEASE_BRANCH if app in WINDOWS_ONLY else "main")
            or (expected_source is not None and plan["source"] != expected_source)):
        raise ValueError("Previous release is not an independent Mac update for this app")
    bundle = root / "macos-arm64"
    if bundle.is_symlink():
        raise ValueError("Unexpected Mac release directory")
    files = {p.name: p for p in bundle.iterdir()}
    with tempfile.TemporaryDirectory() as scratch:
        release = contract.validate_release(app, "stable", files, policy, verifier=verifier, scratch=Path(scratch))
    if (release["coverage"] != "macos-arm64" or release["version"] != version
            or any(release["source"][field] != plan[field] for field in ("repository", "branch"))
            or release["source"]["commit"] != plan["source"]
            or release["inventoryDigest"] != meta["bundles"]["macos-arm64"]["inventoryDigest"]):
        raise ValueError("Previous Mac release differs from the signed bundle")
    url = f"{policy.origin}/downloads/{app}/stable/latest.json"
    if client._fetch_exact(url, policy, contract.MAX_MANIFEST_BYTES) != release["manifestBytes"]:
        raise ValueError("Current Mac feed differs from the signed standalone release")
    verify_links(client, policy, app, {"feed": "latest.json", "version": version}, release)
    if expected_source is not None:
        client._verify_mac_release(release, files)
        for item in release["inventory"]:
            if item["name"] != "latest.json":
                client._fetch_exact(urljoin(url, item["name"]), policy, contract.MAX_FILE_BYTES, item)


def run(args, client, prepare_bundle, release_desktop):
    plan = plan_for(args.app, args.version, args.windows_run, args.windows_attempt)
    windows_only = args.app in WINDOWS_ONLY
    contract = client.contract
    policy_path = args.rehearse_policy or Path(os.environ["LAPKB_PUBLISHER_CONFIG"])
    policy = contract.load_policy(policy_path)
    if (policy.apps[args.app]["sourceRepository"], policy.apps[args.app]["branch"]) != (plan["repository"], plan["branch"]):
        raise ValueError("The installed Hermes policy must approve this app's release source")
    verifier = client._owned_regular_file(os.environ["LAPKB_PUBLISHER_VERIFIER"], private=True)
    signer = prepare_bundle.Signer(
        policy, args.app,
        args.key_file, args.signer, verifier, interpreter=args.signer_node,
    )

    if windows_only:
        target = "windows-x86_64"
        proof = prepare_bundle.read_package_proof(args.candidates / target, plan, target, policy)
        # Bind retries to the exact selected CI package, including the inspected payload.
        plan["windowsProofSha256"] = hashlib.sha256(contract.canonical_json(proof[0])).hexdigest()

    def sign(bundle):
        proofs = {target: proof} if windows_only else {
            t: prepare_bundle.read_package_proof(args.candidates / t, plan, t, policy) for t in TARGETS}
        return prepare_bundle.prepare_from_proofs(plan, policy, proofs, bundle, signer, verifier)

    def verify_mac(version):
        verify_mac_only_release(client, policy, verifier, args.app, version,
                                expected_source=plan["source"] if windows_only else None)

    if args.rehearse_policy:
        with tempfile.TemporaryDirectory(prefix="lapkb-release-rehearsal-") as directory:
            signed = sign(Path(directory) / "bundle")
            print(json.dumps({"rehearsal": True, "app": args.app, "version": args.version,
                              "scopes": sorted(signed["bundles"])}))
        return

    if (os.environ.get("GITHUB_EVENT_NAME"), os.environ.get("GITHUB_REPOSITORY"),
            os.environ.get("GITHUB_REF")) != ("push", plan["repository"], f"refs/tags/v{args.version}"):
        raise ValueError("Hermes publication requires the approved product's version-tag push")

    state = private_dir(private_dir(Path.home() / "lapkb-publisher" / "tag-releases") / args.app)
    # Serialize with the independent Apple publisher while checking and completing its release.
    lock_dir = private_dir(Path.home() / "lapkb-publisher" / "verified-mac" / args.app) if windows_only else state
    with os.fdopen(os.open(lock_dir / ".lock", os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600), "r+") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        bundle = state / args.version
        for other in state.iterdir():
            if other.name != args.version and re.fullmatch(VERSION, other.name) and not (state / f"{other.name}.published" / "complete.json").is_file():
                raise ValueError(f"{args.app} {other.name} has an unfinished release. Re-run its tag workflow before a newer release.")
        if bundle.exists():
            saved = release_desktop.load(bundle / "automation.json")["plan"]
            if (any(saved[key] != plan[key] for key in ("app", "version", "repository", "branch", "source"))
                    or (windows_only and saved != plan)):
                raise ValueError("This version already has signed bytes for a different source or Windows build")
            plan = saved
        release_desktop.check_public_version(plan, policy, bundle.exists(), verify_mac=verify_mac)
        if not bundle.exists():
            with tempfile.TemporaryDirectory(prefix=".prepare-", dir=state) as directory:
                pending = Path(directory) / "bundle"
                sign(pending)
                pending.rename(bundle)
        releases = prepare_bundle.validate_bundles(plan, policy, bundle, verifier)

        def publish(app, channel, directory):
            result = client.publish(app, channel, directory, verifier=verifier)
            result["publicLinks"] = verify_links(client, policy, app, result, releases[result["coverage"]])
            return result

        result_dir = state / f"{args.version}.published"
        with tempfile.TemporaryDirectory(prefix=".verify-", dir=state) as directory:
            latest = Path(directory) / "evidence"
            release_desktop.publish_pair(plan, policy, bundle, verifier, latest, publish=publish)
            if not result_dir.exists():
                latest.rename(result_dir)
        args.result.write_bytes((result_dir / "complete.json").read_bytes())


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("app", choices=PRODUCTS)
    parser.add_argument("version")
    parser.add_argument("candidates", type=Path)
    parser.add_argument("--windows-run", type=int, help="Papir/Checkmate Windows producer workflow run ID")
    parser.add_argument("--windows-attempt", type=int, help="Exact successful Windows producer attempt")
    parser.add_argument("--signer", required=True, type=Path)
    parser.add_argument("--signer-node", type=Path)
    parser.add_argument("--key-file", required=True, type=Path)
    parser.add_argument("--result", type=Path)
    parser.add_argument("--rehearse-policy", type=Path,
                        help="Sign and verify privately without publishing or retaining a release")
    args = parser.parse_args()
    if args.rehearse_policy is None and args.result is None:
        parser.error("--result is required for publication")
    os.umask(0o077)
    client = load_tooling()
    import prepare_bundle
    import release_desktop
    try:
        run(args, client, prepare_bundle, release_desktop)
    except (client.contract.ContractError, OSError, TypeError, KeyError, ValueError) as error:
        raise SystemExit(f"Tagged release stopped: {error}") from None


if __name__ == "__main__":
    main()

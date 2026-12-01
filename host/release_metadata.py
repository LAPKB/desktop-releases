"""Canonical release metadata shared by the package preparer and receiver."""

import hashlib


def expected_receipt(contract, policy, app, channel, version, attestation, manifest_bytes):
    """The single deterministic receipt builder, shared by preparation/validation."""
    coverage = attestation.get("coverage", "full-six")
    manual = contract.release_mode(policy, app, channel, coverage) == "manual-checksum"
    receipt = {
        "schema": "release-receipt-v1", "app": app, "channel": channel, "version": version,
        "source": attestation["source"],
        "buildAttestationSha256": hashlib.sha256(contract.canonical_json(attestation)).hexdigest(),
        "manifestSha256": hashlib.sha256(manifest_bytes).hexdigest(),
        "signatureKeyId": policy.apps[app]["channels"][channel]["keyId"], "targets": {},
    }
    if coverage != "full-six":
        receipt.update(coverage=coverage, feed=contract.feed_for_coverage(coverage))
    if manual:
        receipt["distribution"] = "manual-checksum"
    for target, entry in attestation["targets"].items():
        records = entry["artifacts"]
        receipt["targets"][target] = {
            "packageIdentity": entry["packageIdentity"],
            "roles": {"installer": sorted(i["name"] for i in records if "installer" in i["roles"]),
                      "updater": next((i["name"] for i in records if "updater" in i["roles"]), None)},
            "artifacts": [{k: i[k] for k in ("name", "kind", "roles", "size", "sha256", "signatureKeyId")}
                          for i in records],
        }
        if target == "windows-x86_64" and coverage in ("windows-x64", "launcher-desktop"):
            receipt["targets"][target].update(build=entry["build"], windowsPayload=entry["windowsPayload"])
            if not manual:
                receipt["targets"][target]["installerSignature"] = next(
                    i["updaterSignature"] for i in records if "updater" in i["roles"])
        elif coverage in ("launcher-desktop", "macos-arm64") and "build" in entry:
            receipt["targets"][target]["build"] = entry["build"]
    return receipt

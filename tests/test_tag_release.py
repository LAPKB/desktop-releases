"""Release tags must identify the exact reviewed main version."""
from contextlib import contextmanager
import json
import os
from pathlib import Path
import runpy
import subprocess
import tempfile
import unittest
from unittest.mock import patch

TOOLS = Path(__file__).resolve().parents[1] / "scripts"
validate = runpy.run_path(str(TOOLS / "validate-app-tag.py"))["validate"]


@contextmanager
def repo():
    previous = Path.cwd()
    with tempfile.TemporaryDirectory() as directory:
        os.chdir(directory)
        try:
            subprocess.run(["git", "init", "-q", "-b", "main"], check=True)
            git("config", "user.name", "Release Fixture")
            git("config", "user.email", "release-fixture@example.invalid")
            git("config", "commit.gpgsign", "false")
            Path("package.json").write_text(json.dumps({"name": "bdautodial", "version": "2.0.3"}))
            native = Path("src-tauri")
            native.mkdir()
            (native / "Cargo.toml").write_text('[package]\nname="bdautodial"\nversion="2.0.3"\n')
            (native / "Cargo.lock").write_text('[[package]]\nname="bdautodial"\nversion="2.0.3"\n')
            (native / "tauri.conf.json").write_text(json.dumps({"version": "2.0.3"}))
            git("add", ".")
            git("commit", "-qm", "Reviewed version")
            git("update-ref", "refs/remotes/origin/main", "HEAD")
            git("tag", "-a", "v2.0.3", "-m", "Approved release")
            yield
        finally:
            os.chdir(previous)


def git(*args):
    return subprocess.check_output(["git", *args], text=True, stderr=subprocess.STDOUT).strip()


class TagReleaseTests(unittest.TestCase):
    def assert_tag(self, ref="refs/tags/v2.0.3"):
        with patch.dict(os.environ, {"GITHUB_REF": ref, "GITHUB_SHA": git("rev-parse", "HEAD"),
                                     "GITHUB_REPOSITORY": "LAPKB/BDautodial"}):
            return validate("bdautodial")

    def test_annotated_tag_on_main_accepts_the_exact_version(self):
        with repo():
            self.assertEqual(self.assert_tag(), "2.0.3")

    def test_version_disagreement_stops_the_release(self):
        with repo():
            Path("src-tauri/tauri.conf.json").write_text('{"version":"2.0.2"}')
            with self.assertRaisesRegex(ValueError, "must match"):
                self.assert_tag()

    def test_side_branch_tag_is_rejected_even_after_non_squash_merge(self):
        with repo():
            git("switch", "-qc", "development")
            git("commit", "--allow-empty", "-qm", "Working branch only")
            git("tag", "-f", "v2.0.3")
            git("switch", "-q", "main")
            git("merge", "--no-ff", "-qm", "Reviewed merge", "development")
            git("update-ref", "refs/remotes/origin/main", "HEAD")
            git("switch", "-q", "--detach", "development")
            with self.assertRaisesRegex(ValueError, "first-parent"):
                self.assert_tag()

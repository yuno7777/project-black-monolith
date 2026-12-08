"""Verify workflow version selection and the GitHub environment file boundary."""

import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SELECTOR = Path(__file__).resolve().parents[1] / "release_version.py"


class ReleaseVersionTest(unittest.TestCase):
    def select(self, event, *, requested="", ref="", ref_type="branch"):
        with tempfile.TemporaryDirectory() as temporary:
            env_path = Path(temporary) / "github-env"
            env_path.write_text("KEEP=1\n", encoding="utf-8")
            result = subprocess.run(
                [sys.executable, SELECTOR],
                env={
                    **os.environ,
                    "GITHUB_EVENT_NAME": event,
                    "GITHUB_REF_NAME": ref,
                    "GITHUB_REF_TYPE": ref_type,
                    "GITHUB_ENV": str(env_path),
                    "MONOLITH_REQUESTED_RELEASE_VERSION": requested,
                },
                capture_output=True,
                text=True,
                check=False,
            )
            return result, env_path.read_text(encoding="utf-8")

    def test_selects_one_version_for_each_trigger(self):
        for event, requested, ref, version in (
            ("pull_request", "", "137/merge", "0.3.0-rc.1"),
            ("workflow_dispatch", "0.4.0-rc.5", "main", "0.4.0-rc.5"),
            ("push", "", "v1.2.3", "1.2.3"),
            ("push", "", "v2.0.0-rc.2", "2.0.0-rc.2"),
        ):
            with self.subTest(event=event, ref=ref):
                result, contents = self.select(event, requested=requested, ref=ref,
                                               ref_type="tag" if event == "push" else "branch")
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(contents, f"KEEP=1\nMONOLITH_RELEASE_VERSION={version}\n")

    def test_rejects_invalid_versions_without_writing_environment(self):
        for event, version, ref in (
            ("workflow_dispatch", "", "main"),
            ("workflow_dispatch", "v1.2.3", "main"),
            ("workflow_dispatch", "1.2.3+build", "main"),
            ("workflow_dispatch", "1.2.3-RC.1", "main"),
            ("workflow_dispatch", "１.２.３", "main"),
            ("workflow_dispatch", "/1.2.3", "main"),
            ("workflow_dispatch", "1.2.3\nOTHER=unexpected", "main"),
            ("push", "", "v1.2.3/bad"),
            ("push", "", "1.2.3"),
            ("push", "", "v1.2"),
        ):
            with self.subTest(event=event, version=version, ref=ref):
                result, contents = self.select(event, requested=version, ref=ref,
                                               ref_type="tag" if event == "push" else "branch")
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(contents, "KEEP=1\n")

    def test_version_shaped_branch_cannot_select_a_tag_release(self):
        result, contents = self.select("push", ref="v1.2.3", ref_type="branch")
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(contents, "KEEP=1\n")

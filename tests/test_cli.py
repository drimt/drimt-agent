import contextlib
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

from tests import CLEAN, SCRIPTS, VULN
from drimt import cli, report

ENTRY = os.path.join(SCRIPTS, "drimt_scan.py")


class CliTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.out = self.tmp.name

    def tearDown(self):
        self.tmp.cleanup()

    def run_cli(self, *args):
        err = io.StringIO()
        outb = io.StringIO()
        with contextlib.redirect_stderr(err), contextlib.redirect_stdout(outb):
            code = cli.main(list(args))
        return code, outb.getvalue(), err.getvalue()

    def test_entrypoint_subprocess_zero_dependency(self):
        proc = subprocess.run([sys.executable, ENTRY, "scan", CLEAN, "--out-dir", self.out, "--external", "none", "--fail-on", "medium"],
                              capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        for name in ("drimt-report.md", "drimt-report.json", "drimt-report.sarif"):
            self.assertTrue(os.path.isfile(os.path.join(self.out, name)))

    def test_fail_on_threshold(self):
        code, _, _ = self.run_cli("scan", VULN, "--out-dir", self.out, "--external", "none", "--fail-on", "high")
        self.assertEqual(code, 1)
        code, _, _ = self.run_cli("scan", VULN, "--out-dir", self.out, "--external", "none", "--fail-on", "none")
        self.assertEqual(code, 0)

    def test_github_output_and_pr_format(self):
        gh = os.path.join(self.out, "gh_output")
        with mock.patch.dict(os.environ, {"GITHUB_OUTPUT": gh}):
            self.run_cli("scan", VULN, "--out-dir", self.out, "--external", "none", "--format", "json,sarif,pr", "--github-output")
        with open(gh) as fh:
            kv = dict(line.strip().split("=", 1) for line in fh if "=" in line)
        self.assertGreater(int(kv["total"]), 50)
        self.assertGreater(int(kv["critical"]), 0)
        self.assertTrue(kv["sarif-file"].endswith("drimt-report.sarif"))
        self.assertTrue(kv["pr-comment-file"].endswith("drimt-pr-comment.md"))

    def test_rules_json(self):
        code, out, _ = self.run_cli("rules", "--format", "json")
        self.assertEqual(code, 0)
        self.assertGreater(len(json.loads(out)), 80)

    def test_pr_comment_without_token_prints(self):
        self.run_cli("scan", VULN, "--out-dir", self.out, "--external", "none", "--format", "json")
        with mock.patch.dict(os.environ, {"GITHUB_TOKEN": ""}):
            code, out, _ = self.run_cli("pr-comment", "--report", os.path.join(self.out, "drimt-report.json"))
        self.assertEqual(code, 0)
        self.assertIn(report.PR_MARKER, out)

    def test_pr_comment_upserts(self):
        self.run_cli("scan", VULN, "--out-dir", self.out, "--external", "none", "--format", "json")
        calls = []

        class Resp:
            def __init__(self, body):
                self.body = body

            def read(self):
                return json.dumps(self.body).encode()

            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

        def fake_urlopen(req, timeout=30):
            calls.append((req.get_method(), req.full_url))
            if req.get_method() == "GET":
                page = int(req.full_url.rsplit("page=", 1)[1])
                return Resp([{"id": 77, "body": report.PR_MARKER + " old"}] if page == 1 else [])
            return Resp({"id": 77})

        with mock.patch.dict(os.environ, {"GITHUB_TOKEN": "t"}), mock.patch("urllib.request.urlopen", fake_urlopen):
            self.run_cli("pr-comment", "--report", os.path.join(self.out, "drimt-report.json"), "--repo", "o/r", "--pr", "5")
        self.assertIn(("PATCH", "https://api.github.com/repos/o/r/issues/comments/77"), calls)
        self.assertFalse(any(m == "POST" for m, _ in calls))


if __name__ == "__main__":
    unittest.main()

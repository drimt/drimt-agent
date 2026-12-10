import os
import tempfile
import unittest
from unittest import mock

from tests import VULN
from drimt import external
from drimt.core import Options, ScanContext, run_scan
from drimt.scanners import dependencies


class _Ctx:
    root = "/repo"


class NormalizerTest(unittest.TestCase):
    def test_trivy(self):
        data = {"Results": [
            {"Target": "package-lock.json", "Class": "lang-pkgs", "Vulnerabilities": [
                {"VulnerabilityID": "CVE-2021-23337", "PkgName": "lodash", "InstalledVersion": "4.17.15", "FixedVersion": "4.17.21",
                 "Severity": "HIGH", "Title": "Command injection", "CweIDs": ["CWE-94"], "PrimaryURL": "https://avd.aquasec.com/x"}]},
            {"Target": "k8s/deploy.yaml", "Class": "config", "Type": "kubernetes", "Misconfigurations": [
                {"ID": "KSV017", "AVDID": "AVD-KSV-0017", "Title": "Privileged container", "Severity": "HIGH", "Status": "FAIL",
                 "Message": "privileged", "Resolution": "Set privileged false", "CauseMetadata": {"StartLine": 12}},
                {"ID": "KSV001", "Status": "PASS", "Severity": "LOW"}]},
            {"Target": "/repo/.env", "Class": "secret", "Secrets": [
                {"RuleID": "aws-access-key-id", "Title": "AWS Access Key", "Severity": "CRITICAL", "StartLine": 3, "Match": "AKIA****"}]},
        ]}
        fs = external.parse_trivy(_Ctx(), data)
        self.assertEqual(len(fs), 3)
        vuln, mis, sec = fs
        self.assertEqual(vuln.rule_id, "trivy:CVE-2021-23337")
        self.assertEqual(vuln.severity, "high")
        self.assertIn("A06:2021 Vulnerable and Outdated Components", vuln.frameworks["owasp_top10_2021"])
        self.assertIn("CWE-94", vuln.frameworks["cwe"])
        self.assertEqual(mis.line, 12)
        self.assertTrue(mis.frameworks["owasp_k8s_top10"])
        self.assertEqual(sec.file, ".env")
        self.assertEqual(sec.severity, "critical")

    def test_checkov(self):
        data = [{"check_type": "terraform", "results": {"failed_checks": [
            {"check_id": "CKV_AWS_24", "check_name": "Ensure no SG allows ingress from 0.0.0.0/0 to port 22",
             "file_path": "/main.tf", "file_line_range": [10, 20], "resource": "aws_security_group.ssh",
             "guideline": "https://docs.prismacloud.io/x", "severity": None}]}}]
        f = external.parse_checkov(_Ctx(), data)[0]
        self.assertEqual((f.rule_id, f.file, f.line, f.severity), ("checkov:CKV_AWS_24", "main.tf", 10, "medium"))
        self.assertIn("CIS AWS", f.frameworks["cis_benchmarks"][0])

    def test_semgrep(self):
        data = {"results": [{"check_id": "python.lang.security.audit.formatted-sql-query", "path": "app.py",
                             "start": {"line": 7}, "extra": {"message": "SQL injection", "severity": "ERROR",
                                                             "metadata": {"cwe": ["CWE-89: Improper Neutralization"]}, "lines": "cur.execute(q)"}}]}
        f = external.parse_semgrep(_Ctx(), data)[0]
        self.assertEqual(f.severity, "high")
        self.assertIn("A05:2025 Injection", f.frameworks["owasp_top10_2025"])

    def test_semgrep_owasp_metadata_fills_unmapped_cwe(self):
        data = {"results": [{"check_id": "x", "path": "a.py", "start": {"line": 1}, "extra": {
            "severity": "WARNING", "message": "m", "metadata": {"cwe": "CWE-704: Incorrect Type Conversion",
                                                                "owasp": ["A03:2021 - Injection", "A05:2025 - Injection"]}}}]}
        f = external.parse_semgrep(_Ctx(), data)[0]
        self.assertEqual(f.frameworks["owasp_top10_2021"], ["A03:2021 Injection"])
        self.assertEqual(f.frameworks["owasp_top10_2025"], ["A05:2025 Injection"])
        self.assertEqual(f.frameworks["cwe"], ["CWE-704"])

    def test_gitleaks_redacts(self):
        f = external.parse_gitleaks(_Ctx(), [{"RuleID": "generic-api-key", "Description": "Generic API Key", "File": "a/b.txt",
                                              "StartLine": 2, "Secret": "supersecretvalue", "Match": "key=supersecretvalue"}])[0]  # drimt:ignore SECRET-GENERIC
        self.assertNotIn("supersecretvalue", f.message + f.snippet)
        self.assertIn("CWE-798", f.frameworks["cwe"])

    def test_tool_selection(self):
        with mock.patch("shutil.which", side_effect=lambda t: "/usr/bin/" + t if t in ("trivy", "semgrep") else None):
            self.assertEqual(external.selected_tools("auto"), ["trivy", "semgrep"])
            self.assertEqual(external.selected_tools("semgrep,checkov"), ["semgrep"])
            self.assertEqual(external.selected_tools("none"), [])

    def test_run_all_merges_and_dedupes(self):
        dup = external._ext("semgrep", "x", "eval", "high", "app/app.py", 33, "eval", fw={"cwe": ["CWE-95"]})
        new = external._ext("semgrep", "y", "other", "low", "app/app.py", 2, "other", fw={"cwe": ["CWE-1"]})
        with mock.patch.object(external, "selected_tools", return_value=["semgrep"]), \
                mock.patch.dict(external.RUNNERS, {"semgrep": lambda ctx: [dup, new]}):
            result = run_scan(VULN, Options(external="auto", scanners=["code"]))
        ids = [f.rule_id for f in result["findings"]]
        self.assertIn("semgrep:y", ids)
        self.assertNotIn("semgrep:x", ids, "external duplicate of a built-in finding should be dropped")
        self.assertEqual(result["external_scanners"], ["semgrep"])

    def test_failing_tool_is_noted_not_fatal(self):
        def boom(ctx):
            raise RuntimeError("kaput")
        with mock.patch.object(external, "selected_tools", return_value=["trivy"]), \
                mock.patch.dict(external.RUNNERS, {"trivy": boom}):
            result = run_scan(VULN, Options(external="auto", scanners=["docker"]))
        self.assertTrue(any("kaput" in n for n in result["notes"]))

    def test_single_file_target_scopes_external_tools(self):
        seen = {}

        def fake(ctx):
            seen["target"] = external._target(ctx)
            return [external._ext("trivy", "a", "a", "high", "Dockerfile", 1, "a"),
                    external._ext("trivy", "b", "b", "high", "docker-compose.yml", 1, "b")]
        with mock.patch.object(external, "selected_tools", return_value=["trivy"]), \
                mock.patch.dict(external.RUNNERS, {"trivy": fake}):
            result = run_scan(os.path.join(VULN, "docker", "Dockerfile"), Options(external="auto", scanners=["docker"]))
        self.assertEqual(seen["target"], "Dockerfile")
        self.assertEqual({f.file for f in result["findings"]}, {"Dockerfile"})


class DependencyTest(unittest.TestCase):
    def test_version_compare(self):
        self.assertTrue(dependencies.version_lt("4.17.15", "4.17.21"))
        self.assertFalse(dependencies.version_lt("4.17.21", "4.17.21"))
        self.assertTrue(dependencies.version_lt("2.0.0-rc1", "2.0.0"))
        self.assertTrue(dependencies.version_lt("1.9", "1.10"))
        self.assertFalse(dependencies.version_lt("v0.17.0", "0.17.0"))

    def test_lockfile_parsers(self):
        yarn = 'lodash@^4.17.0:\n  version "4.17.10"\n  resolved "x"\n\n"@babel/core@^7.0.0":\n  version "7.1.0"\n'
        self.assertEqual([(n, v) for _, n, v, _ in dependencies.parse_yarn_lock(yarn)], [("lodash", "4.17.10"), ("@babel/core", "7.1.0")])
        gem = "GEM\n  specs:\n    rails (6.0.0)\n      actionpack (= 6.0.0)\n    rack (2.2.3)\n\nPLATFORMS\n"
        self.assertEqual([(n, v) for _, n, v, _ in dependencies.parse_gemfile_lock(gem)], [("rails", "6.0.0"), ("rack", "2.2.3")])
        comp = '{"packages": [{"name": "guzzlehttp/guzzle", "version": "v7.0.0"}]}'
        self.assertEqual(dependencies.parse_composer_lock(comp)[0][1:3], ("guzzlehttp/guzzle", "7.0.0"))
        pom = "<dependency><groupId>org.apache.logging.log4j</groupId><artifactId>log4j-core</artifactId><version>2.14.1</version></dependency>"
        self.assertEqual(dependencies.parse_pom(pom)[0][1:3], ("org.apache.logging.log4j:log4j-core", "2.14.1"))
        if dependencies.tomllib:
            poetry = '[[package]]\nname = "Jinja2"\nversion = "2.10"\n'
            self.assertEqual(dependencies.parse_toml_lock(poetry, "PyPI")[0][1:3], ("jinja2", "2.10"))

    def test_log4shell_offline(self):
        pkgs = [("Maven", "org.apache.logging.log4j:log4j-core", "2.14.1", 1, "pom.xml"),
                ("Maven", "org.apache.logging.log4j:log4j-core", "2.17.1", 1, "pom.xml")]
        m = dependencies.offline_matches(pkgs)
        self.assertEqual(len(m), 1)
        self.assertIn("CVE-2021-44228", m[0][5]["aliases"])

    def test_osv_client(self):
        calls = []

        def fake_http(url, payload=None, timeout=20):
            calls.append(url)
            if url.endswith("querybatch"):
                return {"results": [{"vulns": [{"id": "GHSA-test"}]}, {}]}
            return {"id": "GHSA-test", "summary": "Bad bug", "aliases": ["CVE-2099-0001"],
                    "database_specific": {"severity": "MODERATE", "cwe_ids": ["CWE-400"]},
                    "affected": [{"package": {"name": "pkg-a"}, "ranges": [{"events": [{"introduced": "0"}, {"fixed": "1.2.3"}]}]}]}

        out = dependencies.osv_matches([("npm", "pkg-a", "1.0.0", 3, "package-lock.json"),
                                        ("npm", "pkg-b", "1.0.0", 4, "package-lock.json")], http=fake_http)
        self.assertEqual(len(out), 1)
        adv = out[0][5]
        self.assertEqual((adv["severity"], adv["fixed"]), ("medium", "1.2.3"))
        self.assertEqual(sum(1 for c in calls if "vulns/" in c), 1)

    def test_osv_failure_falls_back_offline(self):
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "requirements.txt"), "w") as fh:
                fh.write("PyYAML==5.3\n")
            ctx = ScanContext(d, Options(osv=True))
            with mock.patch.object(dependencies, "osv_matches", side_effect=OSError("offline")):
                fs = dependencies.scan(ctx)
            self.assertEqual([f.rule_id for f in fs], ["DEP-VULNERABLE"])
            self.assertTrue(any("OSV lookup failed" in n for n in ctx.notes))


if __name__ == "__main__":
    unittest.main()

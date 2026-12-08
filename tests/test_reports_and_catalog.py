import json
import os
import unittest

from tests import ROOT
from drimt import frameworks, report
from drimt.catalog import RULES
from tests.test_scanners import vuln_result


class CatalogTest(unittest.TestCase):
    def test_every_rule_fully_mapped(self):
        for rule in RULES.values():
            if rule.id == "EXTERNAL":
                continue
            fw = rule.frameworks
            self.assertTrue(fw.get("owasp_top10_2021"), rule.id)
            self.assertTrue(fw.get("owasp_top10_2025"), rule.id)
            self.assertTrue(fw.get("cwe"), rule.id)
            self.assertTrue(rule.remediation, rule.id)
            self.assertIn(rule.severity, ("critical", "high", "medium", "low", "info"), rule.id)

    def test_codes_exist_in_taxonomy(self):
        for rule in RULES.values():
            for short, catalog in frameworks.CATALOGS.items():
                vals = rule.mapping.get(short)
                for v in (vals if isinstance(vals, list) else [vals] if vals else []):
                    self.assertIn(v, catalog, f"{rule.id}: unknown {short} code {v}")

    def test_framework_families_covered(self):
        keys = set()
        for rule in RULES.values():
            keys |= set(rule.frameworks)
        for k in ("owasp_top10_2021", "owasp_top10_2025", "owasp_api_2023", "owasp_llm_2025", "owasp_k8s_top10",
                  "cis_benchmarks", "cwe", "mitre_attack"):
            self.assertIn(k, keys)
        cis = " ".join(v for r in RULES.values() for v in r.frameworks.get("cis_benchmarks", []))
        for bench in ("CIS Docker", "CIS Kubernetes", "CIS AWS", "CIS Azure", "CIS GCP"):
            self.assertIn(bench, cis)

    def test_cwe_fallback_mapping(self):
        fw = frameworks.from_cwes(["CWE-89: SQL Injection", "CWE-918"])
        self.assertIn("A03:2021 Injection", fw["owasp_top10_2021"])
        self.assertIn("A05:2025 Injection", fw["owasp_top10_2025"])
        self.assertIn("A10:2021 Server-Side Request Forgery", fw["owasp_top10_2021"])

    def test_rules_reference_is_up_to_date(self):
        import contextlib
        import io
        from drimt.cli import main
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            main(["rules", "--format", "md"])
        path = os.path.join(ROOT, "skills", "drimt-security-scan", "references", "rules.md")
        with open(path, encoding="utf-8") as fh:
            self.assertEqual(fh.read(), buf.getvalue(),
                             "references/rules.md is stale: run `python3 skills/drimt-security-scan/scripts/drimt_scan.py rules > skills/drimt-security-scan/references/rules.md`")


class ReportTest(unittest.TestCase):
    def test_sarif_structure(self):
        sarif = json.loads(report.to_sarif(vuln_result()))
        self.assertEqual(sarif["version"], "2.1.0")
        run = sarif["runs"][0]
        rule_ids = [r["id"] for r in run["tool"]["driver"]["rules"]]
        self.assertEqual(len(rule_ids), len(set(rule_ids)))
        fps = set()
        for res in run["results"]:
            self.assertEqual(rule_ids[res["ruleIndex"]], res["ruleId"])
            self.assertIn(res["level"], ("error", "warning", "note"))
            loc = res["locations"][0]["physicalLocation"]
            self.assertFalse(loc["artifactLocation"]["uri"].startswith("/"))
            self.assertGreaterEqual(loc["region"]["startLine"], 1)
            fps.add(res["partialFingerprints"]["drimtFingerprint/v1"])
        self.assertEqual(len(fps), len(run["results"]), "fingerprints must be unique per result")
        for r in run["tool"]["driver"]["rules"]:
            float(r["properties"]["security-severity"])
            self.assertIn("security", r["properties"]["tags"])
            self.assertTrue(any(t.startswith("external/cwe/") for t in r["properties"]["tags"]))

    def test_markdown_and_json(self):
        md = report.to_markdown(vuln_result())
        for section in ("# Drimt Security Risk Report", "## Summary", "## Framework coverage", "## Findings by rule",
                        "OWASP Top 10 for LLM Applications", "OWASP Kubernetes Top 10", "OWASP API Security Top 10",
                        "CIS Benchmarks", "MITRE ATT&CK", "**Remediation:**"):
            self.assertIn(section, md)
        data = json.loads(report.to_json(vuln_result()))
        self.assertEqual(data["summary"]["total"], len(data["findings"]))
        self.assertIn("owasp_top10_2025", data["framework_summary"])

    def test_pr_comment(self):
        body = report.to_pr_comment(vuln_result(), details_url="https://example.com/run/1")
        self.assertTrue(body.startswith(report.PR_MARKER))
        self.assertIn("https://example.com/run/1", body)
        self.assertLess(len(body), 65000, "GitHub comments are limited to 65536 chars")
        empty = dict(vuln_result(), findings=[], summary={"total": 0, "critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0})
        self.assertIn("No security findings", report.to_pr_comment(empty))


class ReleaseMetadataTest(unittest.TestCase):
    def read(self, *parts):
        with open(os.path.join(ROOT, *parts), encoding="utf-8") as fh:
            return fh.read()

    def test_versions_and_license_consistent(self):
        from drimt import __version__

        plugin = json.loads(self.read(".claude-plugin", "plugin.json"))
        market = json.loads(self.read(".claude-plugin", "marketplace.json"))["plugins"][0]
        self.assertEqual(plugin["version"], __version__)
        self.assertEqual(market["version"], __version__)
        self.assertEqual(plugin["license"], market["license"])
        self.assertIn("## [%s]" % __version__, self.read("CHANGELOG.md"))
        self.assertEqual(self.read("LICENSE"), self.read("skills", "drimt-security-scan", "LICENSE.txt"))
        self.assertIn("license:", self.read("skills", "drimt-security-scan", "SKILL.md").split("---")[1])

    def test_docs_reference_major_tag(self):
        major = "v" + __import__("drimt").__version__.split(".")[0]
        self.assertIn("uses: drimt/drimt-agent@%s" % major, self.read("README.md"))
        self.assertIn("--branch %s" % major, self.read(".github", "agents", "drimt-security.agent.md"))


if __name__ == "__main__":
    unittest.main()

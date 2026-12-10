import os
import shutil
import tempfile
import unittest

from tests import CLEAN, VULN
from drimt.core import Options, run_scan
from drimt.models import SEVERITY_RANK

_RESULT = {}


def vuln_result():
    if "v" not in _RESULT:
        _RESULT["v"] = run_scan(VULN, Options(external="none"))
    return _RESULT["v"]


def ids_in(result, prefix=""):
    return {f.rule_id for f in result["findings"] if f.file.startswith(prefix)}


class VulnerableFixtureTest(unittest.TestCase):
    def assertRules(self, prefix, expected):
        missing = set(expected) - ids_in(vuln_result(), prefix)
        self.assertFalse(missing, f"rules not detected under {prefix!r}: {sorted(missing)}")

    def test_terraform(self):
        self.assertRules("terraform/", {
            "CLOUD-HARDCODED-CREDENTIALS", "AWS-S3-PUBLIC-ACL", "AWS-S3-PUBLIC-ACCESS-BLOCK", "CLOUD-NET-ADMIN-PORT-OPEN",
            "CLOUD-NET-ALL-TRAFFIC-OPEN", "CLOUD-DB-PUBLIC", "CLOUD-STORAGE-UNENCRYPTED", "CLOUD-IAM-WILDCARD",
            "AWS-IMDSV1-ENABLED", "AWS-CLOUDTRAIL-WEAK", "CLOUD-KMS-NO-ROTATION", "CLOUD-K8S-PUBLIC-ENDPOINT",
            "AZURE-STORAGE-INSECURE", "GCP-BUCKET-PUBLIC", "CLOUD-IAM-ADMIN-ROLE"})

    def test_cloudformation_shares_cloud_rules(self):
        self.assertRules("cloudformation/", {
            "CFN-SECRET-PARAMETER", "AWS-S3-PUBLIC-ACL", "CLOUD-NET-ADMIN-PORT-OPEN", "CLOUD-DB-PUBLIC",
            "CLOUD-STORAGE-UNENCRYPTED", "CLOUD-IAM-WILDCARD", "AWS-IMDSV1-ENABLED", "AWS-CLOUDTRAIL-WEAK"})

    def test_kubernetes(self):
        self.assertRules("k8s/", {
            "K8S-PRIVILEGED", "K8S-PRIV-ESCALATION", "K8S-RUN-AS-ROOT", "K8S-HOST-NAMESPACE", "K8S-HOSTPATH",
            "K8S-DANGEROUS-CAPS", "K8S-IMAGE-NOT-PINNED", "K8S-SECRET-IN-ENV", "K8S-NO-RESOURCE-LIMITS",
            "K8S-RBAC-WILDCARD", "K8S-RBAC-SECRETS", "K8S-CLUSTER-ADMIN-BINDING", "K8S-ANONYMOUS-BINDING",
            "K8S-PUBLIC-LOADBALANCER", "K8S-DEFAULT-NAMESPACE", "K8S-NO-NETWORK-POLICY"})

    def test_helm_chart_rendered_without_helm(self):
        self.assertRules("helm/", {"K8S-PRIVILEGED", "K8S-PRIV-ESCALATION", "K8S-IMAGE-NOT-PINNED", "K8S-NO-RESOURCE-LIMITS"})
        priv = [f for f in vuln_result()["findings"] if f.file.startswith("helm/") and f.rule_id == "K8S-PRIVILEGED"][0]
        self.assertEqual(priv.line, 20, "Helm findings must point at the source template line")

    def test_docker_and_compose(self):
        self.assertRules("docker/", {
            "DOCKER-LATEST-TAG", "DOCKER-SECRET-IN-ENV", "DOCKER-ADD-INSTEAD-OF-COPY", "DOCKER-REMOTE-FETCH-EXEC",
            "DOCKER-WORLD-WRITABLE", "DOCKER-SSH-EXPOSED", "DOCKER-ROOT-USER", "COMPOSE-PRIVILEGED", "COMPOSE-DOCKER-SOCKET",
            "COMPOSE-HOST-NAMESPACE", "COMPOSE-DANGEROUS-CAPS", "COMPOSE-SECCOMP-DISABLED", "COMPOSE-SECRET-IN-ENV",
            "COMPOSE-LATEST-TAG"})

    def test_github_actions(self):
        self.assertRules(".github/", {
            "GHA-PWN-REQUEST", "GHA-SCRIPT-INJECTION", "GHA-UNPINNED-ACTION", "GHA-WRITE-ALL", "GHA-UNSECURE-COMMANDS",
            "GHA-CURL-PIPE-SHELL", "GHA-SELF-HOSTED-PR"})
        inj = [f for f in vuln_result()["findings"] if f.rule_id == "GHA-SCRIPT-INJECTION"][0]
        self.assertEqual(inj.line, 19)

    def test_application_code(self):
        self.assertRules("app/", {
            "CODE-SQL-INJECTION", "CODE-COMMAND-INJECTION", "CODE-EVAL", "CODE-UNSAFE-DESERIALIZATION", "CODE-WEAK-HASH",
            "CODE-TLS-VERIFY-DISABLED", "CODE-DEBUG-ENABLED", "CODE-CORS-WILDCARD", "CODE-JWT-NO-VERIFY", "CODE-XSS-SINK",
            "CODE-SSRF", "CODE-PATH-TRAVERSAL", "CODE-INSECURE-RANDOM", "CODE-MASS-ASSIGNMENT", "CODE-OPEN-REDIRECT",
            "CODE-SENSITIVE-LOG"})

    def test_llm_application_code(self):
        self.assertRules("app/llm_agent.py", {
            "LLM-PROMPT-INJECTION", "LLM-OUTPUT-EXECUTION", "LLM-EXCESSIVE-AGENCY", "LLM-TRUST-REMOTE-CODE",
            "LLM-UNSAFE-MODEL-LOAD", "LLM-SECRET-IN-PROMPT", "LLM-UNBOUNDED-CONSUMPTION"})
        f = [f for f in vuln_result()["findings"] if f.rule_id == "LLM-PROMPT-INJECTION"][0]
        self.assertTrue(any(v.startswith("LLM01") for v in f.frameworks["owasp_llm_2025"]))

    def test_dependencies_offline(self):
        deps = [f for f in vuln_result()["findings"] if f.rule_id == "DEP-VULNERABLE"]
        names = {f.snippet.split("@")[0] for f in deps}
        self.assertTrue({"lodash", "minimist", "express", "pyyaml", "flask", "requests", "django", "golang.org/x/crypto"} <= names, names)
        self.assertNotIn("left-pad", names)
        self.assertIn("DEP-UNPINNED", ids_in(vuln_result(), "deps/"))

    def test_secrets(self):
        self.assertRules("secrets/", {"SECRET-AWS-ACCESS-KEY", "SECRET-AWS-SECRET-KEY", "SECRET-DB-URL-CREDENTIALS", "SECRET-GENERIC"})
        for f in vuln_result()["findings"]:
            if f.category == "secrets":
                self.assertNotIn("wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY", f.snippet + f.message, "secrets must be redacted")
        lines = {f.line for f in vuln_result()["findings"] if f.file == "secrets/settings.py"}
        self.assertNotIn(6, lines, "placeholder ${API_TOKEN} must not be reported")

    def test_sorted_by_severity(self):
        ranks = [SEVERITY_RANK[f.severity] for f in vuln_result()["findings"]]
        self.assertEqual(ranks, sorted(ranks))

    def test_every_finding_is_framework_mapped(self):
        for f in vuln_result()["findings"]:
            self.assertTrue(f.frameworks.get("owasp_top10_2021"), f.rule_id)
            self.assertTrue(f.frameworks.get("owasp_top10_2025"), f.rule_id)
            self.assertTrue(f.frameworks.get("cwe"), f.rule_id)
            self.assertTrue(f.remediation, f.rule_id)


class CleanFixtureTest(unittest.TestCase):
    def test_no_medium_or_higher_findings(self):
        result = run_scan(CLEAN, Options(external="none"))
        serious = [(f.rule_id, f.file, f.line) for f in result["findings"] if SEVERITY_RANK[f.severity] <= SEVERITY_RANK["medium"]]
        self.assertEqual(serious, [])


class DynamicSecretsTest(unittest.TestCase):
    """Token-shaped secrets are generated at runtime so the repo never contains them."""

    def setUp(self):
        self.dir = tempfile.mkdtemp()

    def tearDown(self):
        shutil.rmtree(self.dir)

    def write(self, name, content):
        path = os.path.join(self.dir, name)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w") as fh:
            fh.write(content)

    def test_token_formats(self):
        a36 = "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
        cases = {
            "SECRET-GITHUB-TOKEN": "gh" + "p_" + a36,
            "SECRET-GITLAB-TOKEN": "glp" + "at-" + "abcdefghij0123456789",
            "SECRET-SLACK-TOKEN": "xo" + "xb-" + "123456789012-123456789012-abcdefghijklmnopqrstuvwx",
            "SECRET-STRIPE-KEY": "sk" + "_live_" + "a" * 8 + "B" * 8 + "1" * 10,
            "SECRET-GOOGLE-API-KEY": "AI" + "za" + "SyA" + "x" * 32,
            "SECRET-AI-PROVIDER-KEY": "sk-" + "ant-api03-" + "x" * 90,
            "SECRET-PRIVATE-KEY": "-----BEGIN " + "RSA PRIVATE KEY-----",
        }
        body = "\n".join(f'v{i} = "{v}"' for i, v in enumerate(cases.values())) + "\n"
        self.write("conf.py", body)
        found = {f.rule_id for f in run_scan(self.dir, Options(external="none", scanners=["secrets"]))["findings"]}
        self.assertTrue(set(cases) <= found, set(cases) - found)

    def test_inline_suppression_and_ignore_file(self):
        self.write("a.py", 'password = "Zx81!kq0pP"  # drimt:ignore SECRET-GENERIC\n')
        self.write("b.py", '# drimt:ignore\nimport os; os.system(cmd)\n')
        self.write("vendor_x/c.py", 'password = "Zx81!kq0pP"\n')
        self.write(".drimtignore", "vendor_x/\n")
        result = run_scan(self.dir, Options(external="none"))
        self.assertEqual(result["findings"], [])

    def test_min_severity_filter(self):
        self.write("Dockerfile", "FROM python:3.12.1\nUSER 1000\nADD a.txt /a\n")
        result = run_scan(self.dir, Options(external="none", min_severity="medium"))
        self.assertEqual(result["findings"], [])
        result = run_scan(self.dir, Options(external="none"))
        self.assertIn("DOCKER-ADD-INSTEAD-OF-COPY", {f.rule_id for f in result["findings"]})

    def test_action_pins_accept_sha1_and_sha256(self):
        self.write(".github/workflows/w.yml",
                   "on: push\npermissions: {contents: read}\njobs:\n  j:\n    runs-on: ubuntu-latest\n    steps:\n"
                   f"      - uses: org/a@{'a' * 40}\n      - uses: org/b@{'b' * 64}\n      - uses: org/c@v2\n")
        hits = [f for f in run_scan(self.dir, Options(external="none"))["findings"] if f.rule_id == "GHA-UNPINNED-ACTION"]
        self.assertEqual([f.line for f in hits], [9])

    def test_committed_fixtures_have_no_manifest_names(self):
        from tests import FIXTURES
        from drimt.scanners.dependencies import collect_packages
        from drimt.core import ScanContext
        ctx = ScanContext(FIXTURES, Options(external="none"))
        self.assertEqual(collect_packages(ctx), ([], []),
                         "store fixture manifests as <name>.fixture so supply-chain tools ignore them")
        self.assertTrue(os.path.isfile(os.path.join(VULN, "deps", "go.mod")))

    def test_single_file_target(self):
        self.write("Dockerfile", "FROM ubuntu\n")
        result = run_scan(os.path.join(self.dir, "Dockerfile"), Options(external="none"))
        self.assertIn("DOCKER-LATEST-TAG", {f.rule_id for f in result["findings"]})


if __name__ == "__main__":
    unittest.main()

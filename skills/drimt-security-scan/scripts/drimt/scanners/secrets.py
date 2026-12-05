from __future__ import annotations

import math
import re

from ..catalog import make_finding

SKIP_SUFFIXES = (
    ".png", ".jpg", ".jpeg", ".gif", ".ico", ".svg", ".pdf", ".zip", ".gz", ".tgz", ".jar",
    ".woff", ".woff2", ".ttf", ".eot", ".mp4", ".mp3", ".lock", ".sum", ".min.js", ".map",
)
SKIP_NAMES = {"package-lock.json", "yarn.lock", "pnpm-lock.yaml", "poetry.lock", "Cargo.lock",
              "composer.lock", "Gemfile.lock", "go.sum", "Pipfile.lock", "uv.lock"}

PATTERNS = [
    ("SECRET-AWS-ACCESS-KEY", re.compile(r"\b((?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16})\b")),
    ("SECRET-AWS-SECRET-KEY", re.compile(
        r"(?i)aws.{0,20}?(?:secret|private).{0,20}?['\"=:\s]\s*['\"]?([A-Za-z0-9/+]{40})(?![A-Za-z0-9/+])")),
    ("SECRET-PRIVATE-KEY", re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----")),
    ("SECRET-GITHUB-TOKEN", re.compile(r"\b((?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{82})\b")),
    ("SECRET-GITLAB-TOKEN", re.compile(r"\b(glpat-[A-Za-z0-9_\-]{20})\b")),
    ("SECRET-SLACK-TOKEN", re.compile(
        r"\b(xox[baprs]-[0-9A-Za-z\-]{10,72}|https://hooks\.slack\.com/services/T[A-Z0-9]+/B[A-Z0-9]+/[A-Za-z0-9]{20,})")),
    ("SECRET-STRIPE-KEY", re.compile(r"\b((?:sk|rk)_live_[0-9A-Za-z]{24,99})\b")),
    ("SECRET-GOOGLE-API-KEY", re.compile(r"\b(AIza[0-9A-Za-z_\-]{35})\b")),
    ("SECRET-AI-PROVIDER-KEY", re.compile(
        r"\b(sk-ant-(?:api|admin)\d{2}-[A-Za-z0-9_\-]{80,}|sk-(?:proj-|svcacct-)?[A-Za-z0-9_\-]{20,}T3BlbkFJ[A-Za-z0-9_\-]{20,}|sk-proj-[A-Za-z0-9_\-]{40,}|hf_[A-Za-z]{34})\b")),
    ("SECRET-SAAS-TOKEN", re.compile(
        r"\b(npm_[A-Za-z0-9]{36}|SG\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9_\-]{43}|SK[0-9a-fA-F]{32}|pypi-AgEIcHlwaS5vcmc[A-Za-z0-9_\-]{50,}|dop_v1_[a-f0-9]{64})\b")),
    ("SECRET-AZURE-STORAGE-KEY", re.compile(r"AccountKey=([A-Za-z0-9+/]{86}==)")),
    ("SECRET-DB-URL-CREDENTIALS", re.compile(
        r"\b((?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqps?|mssql)://[^\s:/@'\"]+:([^\s@/'\"$<{]{3,})@[^\s'\"]+)")),
    ("SECRET-JWT", re.compile(r"\b(eyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,})\b")),
]

GENERIC = re.compile(
    r"""(?i)\b([a-z0-9_\-.]*(?:password|passwd|pwd|secret|api[_\-]?key|apikey|access[_\-]?token|auth[_\-]?token|client[_\-]?secret|private[_\-]?key)[a-z0-9_\-.]*)["']?\]?\s*(?::=|=>|=|:)\s*["']([^"'\s]{6,})["']""")
PLACEHOLDER = re.compile(
    r"(?i)^(?:\$\{.*\}|\{\{.*\}\}|<.*>|%\(.*\)s?|\$[A-Z_]+|x{4,}|\*{3,}|\.{3,}|(?:your|my|example|sample|dummy|fake|test|placeholder|changeme_?later|replace|redacted|none|null|undefined|todo)[\w\-]*|.*(?:process\.env|os\.environ|getenv|secretKeyRef|ssm:|secretsmanager).*)$")


def _entropy(s: str) -> float:
    if not s:
        return 0.0
    freq = {c: s.count(c) for c in set(s)}
    return -sum(n / len(s) * math.log2(n / len(s)) for n in freq.values())


def redact(value: str) -> str:
    value = value.strip()
    if len(value) <= 8:
        return "****"
    return value[:4] + "*" * min(12, len(value) - 6) + value[-2:]


def _skip(rel: str) -> bool:
    name = rel.rsplit("/", 1)[-1]
    return name in SKIP_NAMES or rel.lower().endswith(SKIP_SUFFIXES)


def scan(ctx) -> list:
    findings = []
    for rel in ctx.files:
        if _skip(rel):
            continue
        lines = ctx.lines(rel)
        for i, line in enumerate(lines, 1):
            if len(line) > 4000:
                continue
            hit = False
            for rule_id, rx in PATTERNS:
                m = rx.search(line)
                if not m:
                    continue
                secret = m.group(1) if m.groups() else m.group(0)
                if rule_id == "SECRET-DB-URL-CREDENTIALS" and PLACEHOLDER.match(m.group(2)):
                    continue
                findings.append(make_finding(
                    rule_id, rel, i, f"{rule_id.replace('SECRET-', '').replace('-', ' ').title()} detected: {redact(secret)}",
                    snippet=line.replace(secret, redact(secret))))
                hit = True
            if hit:
                continue
            m = GENERIC.search(line)
            if m:
                name, value = m.group(1), m.group(2)
                if PLACEHOLDER.match(value) or _entropy(value) < 2.5 or value.lower() in name.lower():
                    continue
                if re.fullmatch(r"[a-z_]+(\.[a-z_]+)+|[A-Za-z_]+\(.*", value):
                    continue  # attribute access / function call, not a literal secret
                findings.append(make_finding(
                    "SECRET-GENERIC", rel, i, f"Hardcoded value assigned to `{name}`: {redact(value)}",
                    snippet=line.replace(value, redact(value))))
    return findings

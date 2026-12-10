"""Orchestrate established open-source scanners when they are installed.

Each tool's JSON is normalized into :class:`Finding` objects carrying the same
framework mapping as built-in rules (via rule-category defaults plus CWE).
Built-in findings are kept in preference when both report the same issue.
"""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import tempfile

from . import frameworks
from .catalog import RULES
from .models import Finding, normalize_severity

TOOLS = ["trivy", "checkov", "semgrep", "gitleaks"]


def _merge(*maps) -> dict:
    out: dict = {}
    for m in maps:
        for k, v in m.items():
            out[k] = list(dict.fromkeys(out.get(k, []) + list(v)))
    return out


def _base(rule_id: str) -> dict:
    return RULES[rule_id].frameworks


def _category_for_path(path: str) -> str:
    p = path.lower()
    name = p.rsplit("/", 1)[-1]
    if "dockerfile" in name or name.startswith("containerfile"):
        return "DOCKER-ROOT-USER"
    if re.search(r"(^|/)\.github/workflows/", p):
        return "GHA-NO-PERMISSIONS"
    if p.endswith(".tf") or "cloudformation" in p or p.endswith(".template"):
        return "CLOUD-NET-ALL-TRAFFIC-OPEN"
    if p.endswith((".yaml", ".yml")):
        return "K8S-PRIVILEGED"
    return "CODE-DEBUG-ENABLED"


def _infra_frameworks(path: str, check_id: str, cwes=None) -> dict:
    """Framework mapping for IaC misconfigurations from external tools."""
    cid = check_id.upper()
    if "K8S" in cid or "KSV" in cid:
        base = {k: v for k, v in _base("K8S-PRIVILEGED").items() if k in ("owasp_top10_2021", "owasp_top10_2025", "owasp_k8s_top10")}
    elif "DOCKER" in cid or "DS0" in cid:
        base = {k: v for k, v in _base("DOCKER-ROOT-USER").items() if k in ("owasp_top10_2021", "owasp_top10_2025")}
    elif "GHA" in cid or "GITHUB" in cid:
        base = {k: v for k, v in _base("GHA-UNPINNED-ACTION").items() if k in ("owasp_top10_2021", "owasp_top10_2025")}
    else:
        rid = _category_for_path(path)
        base = {k: v for k, v in _base(rid).items() if k in ("owasp_top10_2021", "owasp_top10_2025", "owasp_k8s_top10")}
    if "AWS" in cid:
        base["cis_benchmarks"] = ["CIS AWS Foundations (see tool guideline)"]
    elif "AZURE" in cid or "AZU" in cid:
        base["cis_benchmarks"] = ["CIS Azure Foundations (see tool guideline)"]
    elif "GCP" in cid or "GOOGLE" in cid:
        base["cis_benchmarks"] = ["CIS GCP Foundations (see tool guideline)"]
    elif "K8S" in cid or "KSV" in cid:
        base["cis_benchmarks"] = ["CIS Kubernetes (see tool guideline)"]
    elif "DOCKER" in cid or "DS0" in cid:
        base["cis_benchmarks"] = ["CIS Docker (see tool guideline)"]
    return _merge(base, frameworks.from_cwes(cwes or [])) if cwes else base


def _rel(ctx, path: str) -> str:
    path = str(path or "")
    root = os.path.abspath(ctx.root)
    # Checkov reports "/main.tf" relative to the scan root, so only treat paths under root as absolute.
    if os.path.isabs(path) and (path == root or path.startswith(root + os.sep)):
        path = os.path.relpath(path, root)
    path = path.replace(os.sep, "/")
    while path.startswith("./") or path.startswith("/"):
        path = path[1:] if path.startswith("/") else path[2:]
    return path


def _ext(tool, rule, title, sev, file, line, msg, snippet="", fw=None, remediation="", refs=None) -> Finding:
    return Finding(rule_id=f"{tool}:{rule}", title=title or rule, severity=normalize_severity(sev), file=file, line=line or 1,
                   message=msg or title or rule, snippet=(snippet or "")[:300], category="external", source=tool,
                   frameworks=fw or {}, remediation=remediation or RULES["EXTERNAL"].remediation, references=refs or [])


# ------------------------------------------------------------------ normalizers (pure, unit-tested)
def parse_trivy(ctx, data: dict) -> list:
    out = []
    for res in data.get("Results") or []:
        target = _rel(ctx, res.get("Target", ""))
        for v in res.get("Vulnerabilities") or []:
            fw = _merge(_base("DEP-VULNERABLE"), frameworks.from_cwes(v.get("CweIDs") or []))
            fixed = v.get("FixedVersion")
            out.append(_ext("trivy", v.get("VulnerabilityID"), f"{v.get('PkgName')}: {v.get('Title') or v.get('VulnerabilityID')}",
                            v.get("Severity"), target, 1,
                            f"{v.get('PkgName')}@{v.get('InstalledVersion')} is affected by {v.get('VulnerabilityID')}" + (f". Fixed in {fixed}." if fixed else ""),
                            f"{v.get('PkgName')}@{v.get('InstalledVersion')} {v.get('VulnerabilityID')}", fw,
                            f"Upgrade {v.get('PkgName')} to {fixed} or later." if fixed else "No fix available yet; assess exposure and apply mitigations.",
                            [v.get("PrimaryURL")] if v.get("PrimaryURL") else []))
        for m in res.get("Misconfigurations") or []:
            if m.get("Status") == "PASS":
                continue
            line = ((m.get("CauseMetadata") or {}).get("StartLine")) or 1
            rid = m.get("AVDID") or m.get("ID")
            out.append(_ext("trivy", rid, m.get("Title"), m.get("Severity"), target, line, m.get("Message") or m.get("Description"),
                            m.get("Title"), _infra_frameworks(target, f"{m.get('ID', '')} {rid} {res.get('Type', '')}"),
                            m.get("Resolution") or "", [m.get("PrimaryURL")] if m.get("PrimaryURL") else []))
        for s in res.get("Secrets") or []:
            out.append(_ext("trivy", s.get("RuleID"), s.get("Title") or "Secret", s.get("Severity") or "high", target,
                            s.get("StartLine") or 1, f"{s.get('Title')} detected", s.get("Match", ""), _base("SECRET-GENERIC"),
                            RULES["SECRET-GENERIC"].remediation))
    return out


def parse_checkov(ctx, data) -> list:
    out = []
    reports = data if isinstance(data, list) else [data]
    for rep in reports:
        for c in ((rep or {}).get("results") or {}).get("failed_checks") or []:
            file = _rel(ctx, c.get("repo_file_path") or c.get("file_path") or "")
            lr = c.get("file_line_range") or [1, 1]
            cid = c.get("check_id", "")
            fw = _infra_frameworks(file, f"{cid} {rep.get('check_type', '')}")
            if (rep.get("check_type") == "secrets") or cid.startswith("CKV_SECRET"):
                fw = _base("SECRET-GENERIC")
            out.append(_ext("checkov", cid, c.get("check_name"), c.get("severity") or "medium", file, lr[0],
                            f"{c.get('check_name')} ({c.get('resource', '')})", c.get("resource", ""), fw,
                            f"See {c.get('guideline')}" if c.get("guideline") else "", [c["guideline"]] if c.get("guideline") else []))
    return out


def parse_semgrep(ctx, data: dict) -> list:
    out = []
    sevmap = {"ERROR": "high", "WARNING": "medium", "INFO": "low"}
    for r in data.get("results") or []:
        extra = r.get("extra") or {}
        meta = extra.get("metadata") or {}
        cwes = [str(c).split(":")[0] for c in (meta.get("cwe") if isinstance(meta.get("cwe"), list) else [meta.get("cwe")] if meta.get("cwe") else [])]
        owasp = meta.get("owasp") or []
        owasp = owasp if isinstance(owasp, list) else [owasp]
        extra_map = {"owasp2021": [], "owasp2025": []}
        for o in owasp:
            m = re.match(r"^\s*(A\d{2}):(2021|2025)", str(o))
            if m:
                extra_map[f"owasp{m.group(2)}"].append(m.group(1))
        fw = frameworks.from_cwes(cwes, extra=extra_map)
        sev = (meta.get("impact") if meta.get("impact") in ("HIGH", "MEDIUM", "LOW") else None) or sevmap.get(extra.get("severity", ""), "medium")
        refs = meta.get("references") or []
        out.append(_ext("semgrep", r.get("check_id"), (extra.get("message") or r.get("check_id", ""))[:120], sev,
                        _rel(ctx, r.get("path")), (r.get("start") or {}).get("line", 1), extra.get("message"), extra.get("lines", ""),
                        fw, extra.get("fix") or "", refs if isinstance(refs, list) else [refs]))
    return out


def parse_gitleaks(ctx, data) -> list:
    out = []
    for s in data or []:
        secret = s.get("Secret") or ""
        red = (secret[:4] + "****") if secret else "****"
        out.append(_ext("gitleaks", s.get("RuleID"), s.get("Description") or "Secret", "high", _rel(ctx, s.get("File")),
                        s.get("StartLine") or 1, f"{s.get('Description')} detected: {red}", (s.get("Match") or "").replace(secret, red) if secret else "",
                        _base("SECRET-GENERIC"), RULES["SECRET-GENERIC"].remediation))
    return out


# ------------------------------------------------------------------ runners
def _run(cmd, ctx, ok_codes=(0, 1)):
    proc = subprocess.run(cmd, cwd=ctx.root, capture_output=True, text=True, timeout=ctx.options.timeout)
    if proc.returncode not in ok_codes:
        raise RuntimeError(f"{cmd[0]} exited {proc.returncode}: {proc.stderr.strip()[:300]}")
    return proc.stdout


def _target(ctx):
    return ctx.single_file or "."


def run_trivy(ctx):
    out = _run(["trivy", "fs", "--quiet", "--format", "json", "--scanners", "vuln,misconfig,secret", _target(ctx)], ctx)
    return parse_trivy(ctx, json.loads(out or "{}"))


def run_checkov(ctx):
    where = ["-f", ctx.single_file] if ctx.single_file else ["-d", "."]
    out = _run(["checkov", *where, "-o", "json", "--quiet", "--compact", "--soft-fail"], ctx)
    return parse_checkov(ctx, json.loads(out or "{}"))


def run_semgrep(ctx):
    config = os.environ.get("DRIMT_SEMGREP_CONFIG", "p/default")
    cmd = ["semgrep", "scan", "--json", "--quiet", "--metrics", "off"]
    for c in config.split(","):
        cmd += ["--config", c.strip()]
    out = _run(cmd + [_target(ctx)], ctx)
    return parse_semgrep(ctx, json.loads(out or "{}"))


def run_gitleaks(ctx):
    with tempfile.TemporaryDirectory() as td:
        report = os.path.join(td, "gitleaks.json")
        try:
            _run(["gitleaks", "dir", _target(ctx), "--report-format", "json", "--report-path", report, "--no-banner", "--exit-code", "0"], ctx)
        except RuntimeError:
            _run(["gitleaks", "detect", "--no-git", "--source", _target(ctx), "--report-format", "json", "--report-path", report, "--exit-code", "0"], ctx)
        with open(report, encoding="utf-8") as fh:
            return parse_gitleaks(ctx, json.load(fh))


RUNNERS = {"trivy": run_trivy, "checkov": run_checkov, "semgrep": run_semgrep, "gitleaks": run_gitleaks}


def selected_tools(setting: str) -> list:
    setting = (setting or "auto").strip().lower()
    if setting in ("none", "off", "false", "builtin"):
        return []
    wanted = TOOLS if setting in ("auto", "all") else [t.strip() for t in setting.split(",") if t.strip() in TOOLS]
    return [t for t in wanted if shutil.which(t)]


def run_all(ctx) -> tuple:
    findings, ran = [], []
    setting = ctx.options.external
    tools = selected_tools(setting)
    if setting not in ("auto", "all", "none", "off", "false", "builtin"):
        missing = [t for t in setting.split(",") if t.strip() in TOOLS and t.strip() not in tools]
        for t in missing:
            ctx.notes.append(f"external scanner `{t}` requested but not installed")
    for tool in tools:
        try:
            res = [f for f in RUNNERS[tool](ctx) if f.file and not ctx._excluded(f.file)
                   and (ctx.single_file is None or f.file == ctx.single_file)]
            findings.extend(res)
            ran.append(tool)
        except Exception as exc:
            ctx.notes.append(f"external scanner {tool} failed: {exc}")
    return findings, ran

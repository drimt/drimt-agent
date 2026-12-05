"""Risk framework taxonomy and mapping helpers.

Every built-in rule carries short codes (e.g. ``owasp2021="A05"``); this module
expands them into labelled entries and supplies a CWE-based fallback used to
map findings that come from external scanners.
"""
from __future__ import annotations

import re

FRAMEWORK_KEYS = {
    "owasp2021": "owasp_top10_2021",
    "owasp2025": "owasp_top10_2025",
    "api": "owasp_api_2023",
    "llm": "owasp_llm_2025",
    "k8s": "owasp_k8s_top10",
    "cis": "cis_benchmarks",
    "cwe": "cwe",
    "attack": "mitre_attack",
}

FRAMEWORK_TITLES = {
    "owasp_top10_2021": "OWASP Top 10 (2021)",
    "owasp_top10_2025": "OWASP Top 10 (2025)",
    "owasp_api_2023": "OWASP API Security Top 10 (2023)",
    "owasp_llm_2025": "OWASP Top 10 for LLM Applications (2025)",
    "owasp_k8s_top10": "OWASP Kubernetes Top 10",
    "cis_benchmarks": "CIS Benchmarks",
    "cwe": "CWE",
    "mitre_attack": "MITRE ATT&CK",
}

OWASP_2021 = {
    "A01": "Broken Access Control",
    "A02": "Cryptographic Failures",
    "A03": "Injection",
    "A04": "Insecure Design",
    "A05": "Security Misconfiguration",
    "A06": "Vulnerable and Outdated Components",
    "A07": "Identification and Authentication Failures",
    "A08": "Software and Data Integrity Failures",
    "A09": "Security Logging and Monitoring Failures",
    "A10": "Server-Side Request Forgery",
}

OWASP_2025 = {
    "A01": "Broken Access Control",
    "A02": "Security Misconfiguration",
    "A03": "Software Supply Chain Failures",
    "A04": "Cryptographic Failures",
    "A05": "Injection",
    "A06": "Insecure Design",
    "A07": "Authentication Failures",
    "A08": "Software or Data Integrity Failures",
    "A09": "Security Logging and Alerting Failures",
    "A10": "Mishandling of Exceptional Conditions",
}

OWASP_API_2023 = {
    "API1": "Broken Object Level Authorization",
    "API2": "Broken Authentication",
    "API3": "Broken Object Property Level Authorization",
    "API4": "Unrestricted Resource Consumption",
    "API5": "Broken Function Level Authorization",
    "API6": "Unrestricted Access to Sensitive Business Flows",
    "API7": "Server Side Request Forgery",
    "API8": "Security Misconfiguration",
    "API9": "Improper Inventory Management",
    "API10": "Unsafe Consumption of APIs",
}

OWASP_LLM_2025 = {
    "LLM01": "Prompt Injection",
    "LLM02": "Sensitive Information Disclosure",
    "LLM03": "Supply Chain",
    "LLM04": "Data and Model Poisoning",
    "LLM05": "Improper Output Handling",
    "LLM06": "Excessive Agency",
    "LLM07": "System Prompt Leakage",
    "LLM08": "Vector and Embedding Weaknesses",
    "LLM09": "Misinformation",
    "LLM10": "Unbounded Consumption",
}

OWASP_K8S = {
    "K01": "Insecure Workload Configurations",
    "K02": "Supply Chain Vulnerabilities",
    "K03": "Overly Permissive RBAC Configurations",
    "K04": "Lack of Centralized Policy Enforcement",
    "K05": "Inadequate Logging and Monitoring",
    "K06": "Broken Authentication Mechanisms",
    "K07": "Missing Network Segmentation Controls",
    "K08": "Secrets Management Failures",
    "K09": "Misconfigured Cluster Components",
    "K10": "Outdated and Vulnerable Kubernetes Components",
}

MITRE_ATTACK = {
    "T1021.001": "Remote Services: Remote Desktop Protocol",
    "T1021.004": "Remote Services: SSH",
    "T1059": "Command and Scripting Interpreter",
    "T1068": "Exploitation for Privilege Escalation",
    "T1078.004": "Valid Accounts: Cloud Accounts",
    "T1098": "Account Manipulation",
    "T1133": "External Remote Services",
    "T1190": "Exploit Public-Facing Application",
    "T1195.001": "Supply Chain Compromise: Software Dependencies and Development Tools",
    "T1195.002": "Supply Chain Compromise: Software Supply Chain",
    "T1189": "Drive-by Compromise",
    "T1203": "Exploitation for Client Execution",
    "T1499": "Endpoint Denial of Service",
    "T1528": "Steal Application Access Token",
    "T1530": "Data from Cloud Storage",
    "T1552.001": "Unsecured Credentials: Credentials In Files",
    "T1552.004": "Unsecured Credentials: Private Keys",
    "T1552.005": "Unsecured Credentials: Cloud Instance Metadata API",
    "T1552.007": "Unsecured Credentials: Container API",
    "T1550.001": "Use Alternate Authentication Material: Application Access Token",
    "T1557": "Adversary-in-the-Middle",
    "T1562.008": "Impair Defenses: Disable or Modify Cloud Logs",
    "T1565": "Data Manipulation",
    "T1610": "Deploy Container",
    "T1611": "Escape to Host",
    "T1613": "Container and Resource Discovery",
}

CATALOGS = {
    "owasp2021": OWASP_2021,
    "owasp2025": OWASP_2025,
    "api": OWASP_API_2023,
    "llm": OWASP_LLM_2025,
    "k8s": OWASP_K8S,
    "attack": MITRE_ATTACK,
}

# CWE -> (OWASP 2021, OWASP 2025) used when a finding only carries a CWE
# (Semgrep, Trivy, Checkov). Derived from the CWE lists OWASP publishes per
# category; 2025 moved SSRF into A01 and outdated components into A03.
CWE_TO_OWASP = {
    20: ("A03", "A05"), 22: ("A01", "A01"), 73: ("A04", "A06"), 77: ("A03", "A05"),
    78: ("A03", "A05"), 79: ("A03", "A05"), 88: ("A03", "A05"), 89: ("A03", "A05"),
    90: ("A03", "A05"), 94: ("A03", "A05"), 95: ("A03", "A05"), 113: ("A03", "A05"),
    200: ("A01", "A01"), 209: ("A04", "A10"), 250: ("A05", "A02"), 256: ("A04", "A04"),
    259: ("A07", "A07"), 260: ("A05", "A07"), 269: ("A04", "A01"), 276: ("A01", "A01"),
    284: ("A01", "A01"), 285: ("A01", "A01"), 287: ("A07", "A07"), 295: ("A07", "A04"),
    306: ("A07", "A07"), 307: ("A07", "A07"), 311: ("A02", "A04"), 312: ("A02", "A04"),
    319: ("A02", "A04"), 321: ("A02", "A04"), 326: ("A02", "A04"), 327: ("A02", "A04"),
    328: ("A02", "A04"), 330: ("A02", "A04"), 338: ("A02", "A04"), 346: ("A07", "A07"),
    345: ("A08", "A08"), 352: ("A01", "A01"), 359: ("A01", "A01"), 377: ("A01", "A01"),
    400: ("A04", "A06"), 434: ("A04", "A06"), 494: ("A08", "A08"), 497: ("A01", "A01"),
    502: ("A08", "A08"), 522: ("A04", "A07"), 532: ("A09", "A09"), 538: ("A01", "A01"),
    601: ("A01", "A01"), 611: ("A05", "A02"), 614: ("A05", "A02"), 639: ("A01", "A01"),
    668: ("A01", "A01"), 693: ("A05", "A02"), 732: ("A01", "A01"), 770: ("A04", "A06"),
    778: ("A09", "A09"), 798: ("A07", "A07"), 829: ("A08", "A03"), 862: ("A01", "A01"),
    863: ("A01", "A01"), 915: ("A08", "A08"), 916: ("A02", "A04"), 918: ("A10", "A01"),
    937: ("A06", "A03"), 942: ("A05", "A02"), 1004: ("A05", "A02"), 1021: ("A04", "A06"),
    1035: ("A06", "A03"), 1104: ("A06", "A03"), 1188: ("A05", "A02"), 1321: ("A08", "A05"),
    1333: ("A04", "A06"), 1336: ("A03", "A05"), 1357: ("A06", "A03"), 1395: ("A06", "A03"),
}


def _label(catalog_key: str, code: str) -> str:
    catalog = CATALOGS.get(catalog_key, {})
    if catalog_key == "owasp2021":
        return f"{code}:2021 {catalog.get(code, '')}".strip()
    if catalog_key == "owasp2025":
        return f"{code}:2025 {catalog.get(code, '')}".strip()
    if code in catalog:
        return f"{code} {catalog[code]}"
    return code


def _as_list(value) -> list:
    if value is None:
        return []
    if isinstance(value, (list, tuple)):
        return list(value)
    return [value]


def expand(mapping: dict) -> dict:
    """Turn short codes from a rule definition into labelled framework entries."""
    out: dict = {}
    for short, key in FRAMEWORK_KEYS.items():
        values = _as_list(mapping.get(short))
        if not values:
            continue
        if short == "cwe":
            out[key] = [f"CWE-{int(v)}" for v in values]
        elif short == "cis":
            out[key] = [str(v) for v in values]
        else:
            out[key] = [_label(short, str(v)) for v in values]
    return out


def from_cwes(cwes, extra: dict | None = None) -> dict:
    """Best-effort framework mapping for findings that only carry CWE ids."""
    ids = []
    for c in _as_list(cwes):
        m = re.match(r"^\s*(?:CWE-)?(\d+)", str(c), re.I)
        if m:
            ids.append(int(m.group(1)))
    o21, o25 = [], []
    for cid in ids:
        pair = CWE_TO_OWASP.get(cid)
        if pair:
            if pair[0] not in o21:
                o21.append(pair[0])
            if pair[1] not in o25:
                o25.append(pair[1])
    mapping = {"cwe": ids, "owasp2021": o21, "owasp2025": o25}
    for k, v in (extra or {}).items():
        mapping[k] = _as_list(mapping.get(k)) + [x for x in _as_list(v) if x not in _as_list(mapping.get(k))]
    return expand(mapping)


def tags_for(frameworks: dict) -> list:
    """Short tags for SARIF `properties.tags` so alerts are filterable in GitHub."""
    tags = ["security"]
    for key, values in frameworks.items():
        for v in values:
            code = v.split(" ", 1)[0]
            if key == "owasp_top10_2021":
                tags.append(f"owasp-2021-{code.split(':')[0].lower()}")
            elif key == "owasp_top10_2025":
                tags.append(f"owasp-2025-{code.split(':')[0].lower()}")
            elif key == "owasp_api_2023":
                tags.append(f"owasp-api-{code.lower()}")
            elif key == "owasp_llm_2025":
                tags.append(f"owasp-llm-{code.lower()}")
            elif key == "owasp_k8s_top10":
                tags.append(f"owasp-k8s-{code.lower()}")
            elif key == "cwe":
                tags.append(f"external/cwe/{code.lower()}")
            elif key == "mitre_attack":
                tags.append(f"mitre-attack-{code.lower()}")
    seen, out = set(), []
    for t in tags:
        if t not in seen:
            seen.add(t)
            out.append(t)
    return out

from __future__ import annotations

import hashlib
from dataclasses import asdict, dataclass, field

SEVERITIES = ["critical", "high", "medium", "low", "info"]
SEVERITY_RANK = {s: i for i, s in enumerate(SEVERITIES)}
# GitHub code scanning reads `security-severity` (CVSS-like 0-10) to bucket alerts.
SECURITY_SEVERITY = {"critical": "9.5", "high": "8.0", "medium": "5.5", "low": "3.0", "info": "0.5"}


def normalize_severity(value: str | None, default: str = "medium") -> str:
    if not value:
        return default
    v = str(value).strip().lower()
    aliases = {
        "crit": "critical", "error": "high", "warning": "medium", "warn": "medium",
        "moderate": "medium", "note": "low", "informational": "info", "unknown": default,
        "negligible": "info", "none": "info",
    }
    v = aliases.get(v, v)
    return v if v in SEVERITY_RANK else default


def severity_at_least(sev: str, threshold: str) -> bool:
    return SEVERITY_RANK[normalize_severity(sev)] <= SEVERITY_RANK[normalize_severity(threshold)]


@dataclass
class Finding:
    rule_id: str
    title: str
    severity: str
    file: str
    line: int = 1
    message: str = ""
    snippet: str = ""
    category: str = ""
    source: str = "drimt"
    frameworks: dict = field(default_factory=dict)
    remediation: str = ""
    references: list = field(default_factory=list)
    fingerprint: str = ""

    def __post_init__(self) -> None:
        self.severity = normalize_severity(self.severity)
        self.line = max(1, int(self.line or 1))
        if not self.fingerprint:
            raw = f"{self.rule_id}|{self.file}|{self.snippet.strip() or self.line}"
            self.fingerprint = hashlib.sha256(raw.encode()).hexdigest()[:32]

    @property
    def cwe(self) -> list:
        return self.frameworks.get("cwe", [])

    def to_dict(self) -> dict:
        return asdict(self)

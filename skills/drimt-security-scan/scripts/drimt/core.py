from __future__ import annotations

import fnmatch
import os
import re
import time
from dataclasses import dataclass, field

from . import __version__
from .models import SEVERITY_RANK, Finding, normalize_severity

DEFAULT_EXCLUDES = [
    ".git", "node_modules", "vendor", ".venv", "venv", "env", "__pycache__", "dist", "build",
    ".terraform", "target", ".tox", ".mypy_cache", ".pytest_cache", "coverage", ".next",
    "bower_components", "drimt-report", ".idea", ".vscode",
]
MAX_FILE_BYTES = 1_500_000
IGNORE_FILE = ".drimtignore"
_INLINE_IGNORE = re.compile(r"drimt:ignore(?:[=:\s]+([A-Z0-9_,\- ]+))?", re.I)


@dataclass
class Options:
    min_severity: str = "info"
    external: str = "auto"  # auto | none | comma list (trivy,checkov,semgrep,gitleaks)
    osv: bool = False
    excludes: list = field(default_factory=list)
    scanners: list = field(default_factory=list)  # empty = all built-in scanners
    timeout: int = 600


class ScanContext:
    def __init__(self, root: str, options: Options):
        self.root = os.path.abspath(root)
        self.options = options
        self.excludes = list(DEFAULT_EXCLUDES) + list(options.excludes)
        ignore_path = os.path.join(self.root, IGNORE_FILE)
        if os.path.isfile(ignore_path):
            with open(ignore_path, encoding="utf-8", errors="replace") as fh:
                self.excludes += [l.strip() for l in fh if l.strip() and not l.startswith("#")]
        self._cache: dict = {}
        self.single_file = None
        self.files = self._walk()
        self.notes: list = []

    # ---------------------------------------------------------- files
    def _excluded(self, rel: str) -> bool:
        parts = rel.split("/")
        for pat in self.excludes:
            pat = pat.rstrip("/")
            if pat.startswith("/"):
                pat = pat[1:]
            if "/" not in pat and any(fnmatch.fnmatch(p, pat) for p in parts):
                return True
            if fnmatch.fnmatch(rel, pat) or fnmatch.fnmatch(rel, pat + "/*") or rel.startswith(pat + "/"):
                return True
        return False

    def _walk(self) -> list:
        if os.path.isfile(self.root):
            base = os.path.dirname(self.root)
            name = os.path.basename(self.root)
            self.root = base
            self.single_file = name
            return [name]
        out = []
        for dirpath, dirnames, filenames in os.walk(self.root):
            rel_dir = os.path.relpath(dirpath, self.root).replace(os.sep, "/")
            rel_dir = "" if rel_dir == "." else rel_dir
            dirnames[:] = sorted(d for d in dirnames
                                 if not self._excluded(f"{rel_dir}/{d}".lstrip("/")))
            for f in sorted(filenames):
                rel = f"{rel_dir}/{f}".lstrip("/")
                if self._excluded(rel):
                    continue
                try:
                    if os.path.getsize(os.path.join(dirpath, f)) > MAX_FILE_BYTES:
                        continue
                except OSError:
                    continue
                out.append(rel)
        return out

    def abspath(self, rel: str) -> str:
        return os.path.join(self.root, rel)

    def read(self, rel: str) -> str | None:
        if rel in self._cache:
            return self._cache[rel]
        try:
            with open(self.abspath(rel), "rb") as fh:
                data = fh.read()
        except OSError:
            self._cache[rel] = None
            return None
        if b"\x00" in data[:8192]:
            self._cache[rel] = None
            return None
        text = data.decode("utf-8", errors="replace")
        self._cache[rel] = text
        return text

    def lines(self, rel: str) -> list:
        t = self.read(rel)
        return t.splitlines() if t is not None else []

    def files_matching(self, pred) -> list:
        return [f for f in self.files if pred(f)]

    # ---------------------------------------------------------- suppression
    def suppressed(self, f: Finding) -> bool:
        lines = self.lines(f.file)
        for idx in (f.line - 1, f.line - 2):
            if 0 <= idx < len(lines):
                m = _INLINE_IGNORE.search(lines[idx])
                if m:
                    ids = [x.strip().upper() for x in (m.group(1) or "").replace(" ", ",").split(",") if x.strip()]
                    if not ids or f.rule_id.upper() in ids:
                        return True
        return False


def _dedupe(findings: list) -> list:
    """Drop duplicates (same file/line/CWE) preferring the built-in, framework-mapped finding."""
    seen: dict = {}
    out = []
    for f in sorted(findings, key=lambda x: (x.source != "drimt", x.rule_id == "SECRET-GENERIC", SEVERITY_RANK[x.severity])):
        keys = [(f.rule_id, f.file, f.line)]
        keys += [(c, f.file, f.line) for c in f.cwe]
        if any(k in seen for k in keys):
            continue
        for k in keys:
            seen[k] = True
        out.append(f)
    return out


def run_scan(root: str, options: Options | None = None) -> dict:
    from .scanners import ALL_SCANNERS
    from . import external

    options = options or Options()
    started = time.time()
    ctx = ScanContext(root, options)
    findings: list = []
    ran = []
    for name, fn in ALL_SCANNERS:
        if options.scanners and name not in options.scanners:
            continue
        try:
            findings.extend(fn(ctx))
            ran.append(name)
        except Exception as exc:  # a broken scanner must never abort the scan
            ctx.notes.append(f"scanner {name} failed: {exc!r}")
    ext_findings, ext_ran = external.run_all(ctx)
    findings.extend(ext_findings)

    findings = [f for f in findings if not ctx.suppressed(f)]
    findings = _dedupe(findings)
    threshold = SEVERITY_RANK[normalize_severity(options.min_severity, "info")]
    findings = [f for f in findings if SEVERITY_RANK[f.severity] <= threshold]
    findings.sort(key=lambda f: (SEVERITY_RANK[f.severity], f.rule_id, f.file, f.line))

    counts = {s: 0 for s in SEVERITY_RANK}
    for f in findings:
        counts[f.severity] += 1
    return {
        "tool": {"name": "drimt", "version": __version__},
        "target": ctx.root,
        "scanned_files": len(ctx.files),
        "duration_seconds": round(time.time() - started, 2),
        "scanners": ran,
        "external_scanners": ext_ran,
        "notes": ctx.notes,
        "summary": {"total": len(findings), **counts},
        "findings": findings,
    }

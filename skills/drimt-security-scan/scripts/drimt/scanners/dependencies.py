from __future__ import annotations

import json
import os
import re
import urllib.request

from ..catalog import make_finding

try:  # Python 3.11+
    import tomllib  # type: ignore
except Exception:  # pragma: no cover
    tomllib = None

OSV_BATCH = "https://api.osv.dev/v1/querybatch"
OSV_VULN = "https://api.osv.dev/v1/vulns/"
DATA = os.path.join(os.path.dirname(os.path.dirname(__file__)), "data", "advisories.json")


# ------------------------------------------------------------------ versions
def _vkey(v: str):
    v = str(v).strip().lstrip("v=^~")
    main = re.split(r"[-+]", v, 1)[0]
    parts = []
    for p in re.split(r"[.]", main):
        m = re.match(r"(\d+)(.*)", p)
        parts.append((int(m.group(1)), m.group(2)) if m else (0, p))
    while len(parts) < 4:
        parts.append((0, ""))
    pre = 0 if re.search(r"-(alpha|beta|rc|pre|dev)|(a|b|rc)\d+$", v) else 1
    return tuple(parts), pre


def version_lt(a: str, b: str) -> bool:
    return _vkey(a) < _vkey(b)


# ------------------------------------------------------------------ lockfile parsers
def _line_index(text: str):
    def find(needle: str) -> int:
        idx = text.find(needle)
        return text.count("\n", 0, idx) + 1 if idx >= 0 else 1
    return find


def parse_package_lock(text):
    data = json.loads(text)
    find = _line_index(text)
    out = []
    pkgs = data.get("packages")
    if isinstance(pkgs, dict):
        for path, meta in pkgs.items():
            if not path or not isinstance(meta, dict) or "version" not in meta:
                continue
            name = meta.get("name") or path.split("node_modules/")[-1]
            out.append(("npm", name, meta["version"], find(f'"{path}"')))
    else:
        def walk(deps):
            for name, meta in (deps or {}).items():
                if isinstance(meta, dict) and "version" in meta:
                    out.append(("npm", name, meta["version"], find(f'"{name}"')))
                    walk(meta.get("dependencies"))
        walk(data.get("dependencies"))
    return out


def parse_yarn_lock(text):
    out = []
    lines = text.splitlines()
    current = None
    for i, line in enumerate(lines, 1):
        if line and not line.startswith(" ") and line.rstrip().endswith(":"):
            spec = line.rstrip(":").split(",")[0].strip().strip('"')
            current = (spec.rsplit("@", 1)[0] if not spec.startswith("@") else "@" + spec[1:].rsplit("@", 1)[0], i)
        m = re.match(r'^\s+version:?\s+"?([^"\s]+)"?', line)
        if m and current:
            out.append(("npm", current[0], m.group(1), current[1]))
            current = None
    return out


def parse_pnpm_lock(text):
    out = []
    for i, line in enumerate(text.splitlines(), 1):
        m = re.match(r"^\s{2}'?/?(@?[^@\s'(]+)@(\d[^:'(\s]*)", line)
        if m:
            out.append(("npm", m.group(1), m.group(2), i))
    return out


def parse_requirements(text):
    out, unpinned = [], []
    for i, line in enumerate(text.splitlines(), 1):
        line = line.split("#", 1)[0].strip()
        if not line or line.startswith(("-", "git+", "http")):
            continue
        m = re.match(r"^([A-Za-z0-9_.\-]+)(\[[^\]]*\])?\s*==\s*([^\s;,]+)", line)
        if m:
            out.append(("PyPI", m.group(1).lower(), m.group(3), i))
        elif re.match(r"^[A-Za-z0-9_.\-]+", line):
            unpinned.append((line, i))
    return out, unpinned


def parse_toml_lock(text, ecosystem):
    if tomllib is None:
        return []
    data = tomllib.loads(text)
    find = _line_index(text)
    out = []
    for p in data.get("package", []):
        if "name" in p and "version" in p:
            name = p["name"].lower() if ecosystem == "PyPI" else p["name"]
            out.append((ecosystem, name, str(p["version"]), find(f'name = "{p["name"]}"')))
    return out


def parse_pipfile_lock(text):
    data = json.loads(text)
    find = _line_index(text)
    out = []
    for section in ("default", "develop"):
        for name, meta in (data.get(section) or {}).items():
            v = str(meta.get("version", "")).lstrip("=")
            if v:
                out.append(("PyPI", name.lower(), v, find(f'"{name}"')))
    return out


def parse_go_mod(text):
    out = []
    in_req = False
    for i, line in enumerate(text.splitlines(), 1):
        s = line.split("//", 1)[0].strip()
        if s.startswith("require ("):
            in_req = True
            continue
        if in_req and s == ")":
            in_req = False
            continue
        m = re.match(r"^(?:require\s+)?([\w.\-/]+\.[\w.\-/]+)\s+(v[\w.\-+]+)", s) if (in_req or s.startswith("require ")) else None
        if m:
            out.append(("Go", m.group(1), m.group(2).lstrip("v"), i))
    return out


def parse_gemfile_lock(text):
    out = []
    in_specs = False
    for i, line in enumerate(text.splitlines(), 1):
        if line.strip() == "specs:":
            in_specs = True
            continue
        if in_specs and line and not line.startswith(" "):
            in_specs = False
        m = re.match(r"^ {4}([A-Za-z0-9_.\-]+) \(([^)\s]+)\)$", line) if in_specs else None
        if m:
            out.append(("RubyGems", m.group(1), m.group(2), i))
    return out


def parse_composer_lock(text):
    data = json.loads(text)
    find = _line_index(text)
    return [("Packagist", p["name"], str(p["version"]).lstrip("v"), find(f'"name": "{p["name"]}"'))
            for p in (data.get("packages") or []) + (data.get("packages-dev") or []) if "name" in p and "version" in p]


def parse_pom(text):
    out = []
    for m in re.finditer(r"<dependency>\s*<groupId>([^<]+)</groupId>\s*<artifactId>([^<]+)</artifactId>\s*<version>([^<$]+)</version>", text):
        out.append(("Maven", f"{m.group(1).strip()}:{m.group(2).strip()}", m.group(3).strip(), text.count("\n", 0, m.start()) + 1))
    return out


PARSERS = {
    "package-lock.json": parse_package_lock,
    "npm-shrinkwrap.json": parse_package_lock,
    "yarn.lock": parse_yarn_lock,
    "pnpm-lock.yaml": parse_pnpm_lock,
    "poetry.lock": lambda t: parse_toml_lock(t, "PyPI"),
    "uv.lock": lambda t: parse_toml_lock(t, "PyPI"),
    "Cargo.lock": lambda t: parse_toml_lock(t, "crates.io"),
    "Pipfile.lock": parse_pipfile_lock,
    "go.mod": parse_go_mod,
    "Gemfile.lock": parse_gemfile_lock,
    "composer.lock": parse_composer_lock,
    "pom.xml": parse_pom,
}


def collect_packages(ctx):
    pkgs, unpinned = [], []
    for rel in ctx.files:
        name = rel.rsplit("/", 1)[-1]
        text = None
        try:
            if re.fullmatch(r"requirements([\-_.\w]*)\.txt", name):
                text = ctx.read(rel) or ""
                p, u = parse_requirements(text)
                pkgs += [(e, n, v, l, rel) for e, n, v, l in p]
                unpinned += [(spec, l, rel) for spec, l in u]
            elif name in PARSERS:
                text = ctx.read(rel) or ""
                pkgs += [(e, n, v, l, rel) for e, n, v, l in PARSERS[name](text)]
        except Exception as exc:
            ctx.notes.append(f"could not parse {rel}: {exc!r}")
    return pkgs, unpinned


# ------------------------------------------------------------------ advisory sources
def offline_matches(pkgs):
    with open(DATA, encoding="utf-8") as fh:
        advisories = json.load(fh)["advisories"]
    index: dict = {}
    for a in advisories:
        index.setdefault((a["ecosystem"], a["name"].lower()), []).append(a)
    out = []
    for eco, name, ver, line, rel in pkgs:
        for a in index.get((eco, name.lower()), []):
            if version_lt(ver, a["fixed"]) and (not a.get("introduced") or not version_lt(ver, a["introduced"])):
                out.append((eco, name, ver, line, rel, a))
    return out


def _http_json(url, payload=None, timeout=20):
    data = json.dumps(payload).encode() if payload is not None else None
    req = urllib.request.Request(url, data=data, headers={"Content-Type": "application/json", "User-Agent": "drimt"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310 - fixed https endpoints drimt:ignore
        return json.loads(resp.read().decode())


def _osv_severity(v: dict) -> str:
    sev = (v.get("database_specific") or {}).get("severity")
    if sev:
        return {"MODERATE": "medium"}.get(str(sev).upper(), str(sev).lower())
    for s in v.get("severity") or []:
        score = str(s.get("score", ""))
        m = re.match(r"^(\d+(\.\d+)?)$", score)
        if m:
            x = float(m.group(1))
            return "critical" if x >= 9 else "high" if x >= 7 else "medium" if x >= 4 else "low"
    return "medium"


def _osv_fixed(v: dict, name: str):
    for aff in v.get("affected") or []:
        if (aff.get("package") or {}).get("name", "").lower() != name.lower():
            continue
        for r in aff.get("ranges") or []:
            for ev in r.get("events") or []:
                if "fixed" in ev:
                    return ev["fixed"]
    return None


def osv_matches(pkgs, http=_http_json, max_details=300):
    if not pkgs:
        return []
    queries = [{"package": {"name": n, "ecosystem": e}, "version": v} for e, n, v, _, _ in pkgs]
    results = []
    for i in range(0, len(queries), 500):
        resp = http(OSV_BATCH, {"queries": queries[i:i + 500]})
        results += resp.get("results", [])
    details: dict = {}
    out = []
    for pkg, res in zip(pkgs, results):
        for vref in (res or {}).get("vulns") or []:
            vid = vref["id"]
            if vid not in details and len(details) < max_details:
                try:
                    details[vid] = http(OSV_VULN + vid)
                except Exception:
                    details[vid] = {"id": vid}
            v = details.get(vid, {"id": vid})
            out.append((*pkg, {
                "id": vid, "aliases": v.get("aliases", []), "severity": _osv_severity(v),
                "summary": v.get("summary") or v.get("details", "")[:160] or "Known vulnerability",
                "fixed": _osv_fixed(v, pkg[1]), "cwes": (v.get("database_specific") or {}).get("cwe_ids", []),
            }))
    return out


def scan(ctx) -> list:
    pkgs, unpinned = collect_packages(ctx)
    out = []
    for spec, line, rel in unpinned:
        out.append(make_finding("DEP-UNPINNED", rel, line, f"`{spec}` is not pinned to an exact version", spec))
    matches = None
    if ctx.options.osv and pkgs:
        try:
            matches = osv_matches(pkgs)
        except Exception as exc:
            ctx.notes.append(f"OSV lookup failed ({exc!r}); falling back to bundled advisories")
    if matches is None:
        matches = offline_matches(pkgs)
    seen = set()
    for eco, name, ver, line, rel, adv in matches:
        key = (rel, name, ver, adv["id"])
        if key in seen:
            continue
        seen.add(key)
        ids = [adv["id"]] + [a for a in adv.get("aliases", []) if a != adv["id"]]
        fixed = adv.get("fixed")
        msg = f"{name}@{ver} ({eco}) is affected by {', '.join(ids[:3])}: {adv.get('summary', '')}"
        if fixed:
            msg += f". Fixed in {fixed}."
        cwes = [int(str(c).replace("CWE-", "")) for c in adv.get("cwes", []) if str(c).replace("CWE-", "").isdigit()]
        f = make_finding("DEP-VULNERABLE", rel, line, msg, f"{name}@{ver} {adv['id']}", severity=adv.get("severity"),
                         extra={"cwe": cwes} if cwes else None)
        f.references = [f"https://osv.dev/vulnerability/{adv['id']}"]
        if fixed:
            f.remediation = f"Upgrade `{name}` to {fixed} or later and regenerate the lockfile."
        out.append(f)
    return out

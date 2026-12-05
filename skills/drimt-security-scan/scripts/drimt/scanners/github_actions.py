from __future__ import annotations

import re

from ..catalog import make_finding
from ..yamlparse import line_of, load_all
from .docker import PIPE_SHELL

UNTRUSTED = re.compile(
    r"\$\{\{\s*(github\.event\.(?:issue\.(?:title|body)|pull_request\.(?:title|body|head\.ref|head\.label|head\.repo\.default_branch)"
    r"|comment\.body|review\.body|review_comment\.body|pages\.[^}]*?\.page_name|commits\.[^}]*?\.(?:message|author\.(?:email|name))"
    r"|head_commit\.(?:message|author\.(?:email|name))|discussion\.(?:title|body)|workflow_run\.(?:head_branch|head_commit\.message))"
    r"|github\.head_ref|inputs\.[\w\-]+)\s*\}\}")
PR_HEAD_REF = re.compile(r"github\.event\.pull_request\.head\.(sha|ref)|github\.head_ref|refs/pull/")
SHA = re.compile(r"^[0-9a-f]{40}(?:[0-9a-f]{24})?$")  # SHA-1 or SHA-256 object ids
TRUSTED_OWNERS = ("actions/", "github/")


def is_workflow(rel: str) -> bool:
    return bool(re.search(r"(^|/)\.github/workflows/[^/]+\.ya?ml$", rel))


def _triggers(doc) -> set:
    on = doc.get("on", doc.get(True))
    if isinstance(on, str):
        return {on}
    if isinstance(on, list):
        return {str(x) for x in on}
    if isinstance(on, dict):
        return {str(k) for k in on}
    return set()


def _find_line(lines, start: int, needle: str) -> int:
    for i in range(max(0, start - 1), len(lines)):
        if needle in lines[i]:
            return i + 1
    return start


def scan_workflow(ctx, rel: str) -> list:
    out = []
    text = ctx.read(rel) or ""
    lines = text.splitlines()
    for doc in load_all(text):
        if not isinstance(doc, dict) or not isinstance(doc.get("jobs"), dict):
            continue
        triggers = _triggers(doc)
        prt = "pull_request_target" in triggers or "workflow_run" in triggers
        has_pr = bool(triggers & {"pull_request", "pull_request_target"})
        top_perms = doc.get("permissions")
        if top_perms == "write-all":
            out.append(make_finding("GHA-WRITE-ALL", rel, line_of(doc, "permissions"), "Workflow grants write-all permissions", "permissions: write-all"))
        jobs = doc["jobs"]
        any_job_perms = False
        for jname, job in jobs.items():
            if not isinstance(job, dict):
                continue
            jln = line_of(jobs, jname)
            if "permissions" in job:
                any_job_perms = True
                if job.get("permissions") == "write-all":
                    out.append(make_finding("GHA-WRITE-ALL", rel, line_of(job, "permissions", jln), f"Job `{jname}` grants write-all permissions", "permissions: write-all"))
            runs_on = job.get("runs-on")
            if has_pr and "self-hosted" in str(runs_on):
                out.append(make_finding("GHA-SELF-HOSTED-PR", rel, line_of(job, "runs-on", jln), f"Job `{jname}` runs PR code on a self-hosted runner", f"runs-on: {runs_on}"))
            env_all = {**(doc.get("env") or {}), **(job.get("env") or {})} if isinstance(doc.get("env") or {}, dict) and isinstance(job.get("env") or {}, dict) else {}
            if str(env_all.get("ACTIONS_ALLOW_UNSECURE_COMMANDS", "")).lower() == "true":
                out.append(make_finding("GHA-UNSECURE-COMMANDS", rel, _find_line(lines, 1, "ACTIONS_ALLOW_UNSECURE_COMMANDS"), "ACTIONS_ALLOW_UNSECURE_COMMANDS is enabled", "ACTIONS_ALLOW_UNSECURE_COMMANDS: true"))
            uses_job = job.get("uses")
            if isinstance(uses_job, str):
                out.extend(_check_uses(rel, uses_job, line_of(job, "uses", jln)))
            steps = job.get("steps") or []
            for idx, step in enumerate(steps if isinstance(steps, list) else []):
                if not isinstance(step, dict):
                    continue
                sln = line_of(steps, idx, jln)
                uses = step.get("uses")
                if isinstance(uses, str):
                    out.extend(_check_uses(rel, uses, line_of(step, "uses", sln)))
                    with_ = step.get("with") or {}
                    if prt and uses.startswith("actions/checkout") and isinstance(with_, dict) and PR_HEAD_REF.search(str(with_.get("ref", ""))):
                        out.append(make_finding("GHA-PWN-REQUEST", rel, line_of(with_, "ref", sln),
                                                f"Job `{jname}` checks out the PR head under a privileged trigger", f"ref: {with_.get('ref')}"))
                    if uses.startswith("actions/github-script") and isinstance(with_, dict):
                        script = str(with_.get("script", ""))
                        for m in UNTRUSTED.finditer(script):
                            out.append(make_finding("GHA-SCRIPT-INJECTION", rel, _find_line(lines, sln, m.group(0)),
                                                    f"`{m.group(1)}` is interpolated into github-script", m.group(0)))
                run = step.get("run")
                if isinstance(run, str):
                    for m in UNTRUSTED.finditer(run):
                        sev = "medium" if m.group(1).startswith("inputs.") else None
                        out.append(make_finding("GHA-SCRIPT-INJECTION", rel, _find_line(lines, sln, m.group(0)),
                                                f"`{m.group(1)}` is interpolated directly into a shell script", m.group(0), severity=sev))
                    if PIPE_SHELL.search(run):
                        pm = PIPE_SHELL.search(run)
                        out.append(make_finding("GHA-CURL-PIPE-SHELL", rel, _find_line(lines, sln, pm.group(0)[:20]), "Remote script piped to shell", pm.group(0)))
                senv = step.get("env") or {}
                if isinstance(senv, dict) and str(senv.get("ACTIONS_ALLOW_UNSECURE_COMMANDS", "")).lower() == "true":
                    out.append(make_finding("GHA-UNSECURE-COMMANDS", rel, line_of(senv, "ACTIONS_ALLOW_UNSECURE_COMMANDS", sln), "ACTIONS_ALLOW_UNSECURE_COMMANDS is enabled", "ACTIONS_ALLOW_UNSECURE_COMMANDS: true"))
        if top_perms is None and not any_job_perms:
            out.append(make_finding("GHA-NO-PERMISSIONS", rel, 1, "No `permissions:` block; GITHUB_TOKEN uses repository defaults", "permissions: (unset)"))
    return out


def _check_uses(rel, uses: str, line: int) -> list:
    if uses.startswith(("./", "docker://")) or "@" not in uses:
        return []
    ref = uses.rsplit("@", 1)[1]
    if SHA.match(ref):
        return []
    if uses.startswith(TRUSTED_OWNERS):
        return [make_finding("GHA-UNPINNED-ACTION", rel, line, f"First-party `{uses}` uses mutable ref `{ref}`",
                             f"uses: {uses}", severity="info")]
    return [make_finding("GHA-UNPINNED-ACTION", rel, line, f"`{uses}` is pinned to a mutable ref `{ref}`", f"uses: {uses}")]


def scan(ctx) -> list:
    out = []
    for rel in ctx.files:
        if is_workflow(rel):
            out.extend(scan_workflow(ctx, rel))
    return out

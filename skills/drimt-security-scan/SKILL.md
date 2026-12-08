---
name: drimt-security-scan
description: Detects security risk in infrastructure and code (Terraform, CloudFormation, Kubernetes, Helm, Dockerfiles, docker-compose, GitHub Actions, hardcoded secrets, vulnerable dependencies, application and LLM code) and maps every finding to OWASP Top 10 2021/2025, OWASP API Security Top 10, OWASP Top 10 for LLM Applications, OWASP Kubernetes Top 10, CIS Benchmarks, CWE and MITRE ATT&CK. Use when the user asks for a security review, risk assessment, vulnerability or misconfiguration scan, secrets scan, compliance/framework mapping, or wants to harden IaC, CI pipelines, containers or code.
license: Proprietary (Drimt, all rights reserved). Use only under a commercial agreement; complete terms in LICENSE.txt.
---

# Drimt security risk scan

A zero-dependency scanner (Python 3.10+ standard library) lives in `scripts/`. It runs a built-in ruleset and, when installed, also orchestrates Trivy, Checkov, Semgrep and Gitleaks, normalizing everything into one framework-mapped, severity-ranked report (Markdown, JSON, SARIF).

All paths below are relative to this skill's directory (the folder containing this `SKILL.md`). When installed as a Claude Code plugin this is `${CLAUDE_PLUGIN_ROOT}/skills/drimt-security-scan`; when copied manually it is `~/.claude/skills/drimt-security-scan`.

## Workflow

1. **Scope.** Confirm the target directory (default: the repository root). Note which stacks are present (IaC, containers, CI, app code, LLM features) so the summary can speak to them.

2. **Scan.** Run:

   ```bash
   python3 <skill-dir>/scripts/drimt_scan.py scan <target> --out-dir drimt-report --format md,json,sarif
   ```

   Useful options:
   - `--osv` to query OSV.dev for complete dependency vulnerability data (needs network; falls back to a small bundled advisory set otherwise).
   - `--external none` to use only the built-in rules; `--external trivy,semgrep` to pick tools. Default `auto` uses whatever is on `PATH`. Run `scripts/drimt_scan.py tools` to see what is available.
   - `--min-severity medium` to cut noise, `--exclude 'tests/fixtures/*'` (repeatable) or a `.drimtignore` file to skip paths.
   - `--fail-on high` returns exit code 1 when findings at or above that severity exist (for gating).

3. **Triage.** Read `drimt-report/drimt-report.json` (findings are already sorted by severity). For each critical/high finding, open the referenced `file:line` and confirm it is real: check whether the value is a placeholder, whether the code path is reachable, and whether a compensating control exists elsewhere (for example a NetworkPolicy, WAF, or `env:` indirection). Treat the scanner as a lead generator; do not report unverified findings as confirmed. Mark false positives and suggest `# drimt:ignore RULE-ID` only when the user agrees.

4. **Report.** Give the user:
   - A one-line risk verdict and the severity counts.
   - The top risks (verified), each with location, why it matters (impact/attack path), the framework mapping (OWASP 2025 + the specific Top 10 family + CIS/CWE/ATT&CK), and the concrete fix.
   - A framework coverage view: which OWASP/CIS categories have findings. `drimt-report.md` already contains this table; summarize it rather than pasting it whole.
   - Gaps that static analysis cannot assess (see `references/frameworks.md` → "Not statically detectable") phrased as follow-up questions, e.g. object-level authorization (API1), RAG tenant isolation (LLM08).

5. **Fix (when asked).** Apply the remediation from the finding (and patterns in `references/remediation.md`), keep changes minimal, then re-run the scan to show the finding is gone. Never paste a detected secret into chat or commits; redact it and tell the user to rotate it.

## What it covers

| Area | Examples of checks |
|---|---|
| Terraform / CloudFormation (AWS, Azure, GCP) | public S3/GCS/Blob, 0.0.0.0/0 on SSH/RDP/DB ports, public RDS/SQL, unencrypted storage, IAM `*`, CloudTrail gaps, KMS rotation, IMDSv1, public EKS/legacy ABAC, hardcoded provider keys |
| Kubernetes / Helm | privileged, privilege escalation, root, host namespaces, hostPath/docker.sock, capabilities, limits, unpinned images, literal secrets, RBAC wildcards/cluster-admin/anonymous, public LoadBalancer, missing NetworkPolicy |
| Dockerfile / Compose | root user, unpinned base, curl \| sh, secrets in ENV/ARG, ADD, chmod 777, SSH, privileged, docker.sock, host network, caps, seccomp off |
| GitHub Actions | pull_request_target "pwn request", script injection, unpinned actions, write-all, unsecure commands, self-hosted on PRs |
| Secrets | AWS, GitHub, GitLab, Slack, Stripe, Google, OpenAI/Anthropic/HF, Azure, DB URLs, JWTs, private keys, generic high-entropy assignments |
| Dependencies | npm/yarn/pnpm, pip/poetry/uv/Pipfile, Go, Ruby, Cargo, Composer, Maven; OSV.dev or bundled advisories |
| App code | SQLi, command injection, eval, deserialization, weak crypto, TLS off, CORS `*`, JWT none/unverified, XSS sinks, SSRF, path traversal, mass assignment, open redirect, debug mode |
| LLM apps | prompt injection, model output executed, excessive agency (shell/REPL tools), `trust_remote_code`, pickle model loads, secrets in system prompts, unbounded tokens |

The complete rule list with mappings is in `references/rules.md` (generated from `scripts/drimt/catalog.py`, the single source of truth shared with the GitHub Action and Copilot agent).

## Reference files

- `references/rules.md`: every rule, severity and framework mapping.
- `references/frameworks.md`: framework versions, how mapping works, and what needs manual review.
- `references/remediation.md`: secure configuration snippets per technology.

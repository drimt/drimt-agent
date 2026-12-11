# Drimt Agent

An installable security agent that detects risk in infrastructure and code and maps every finding to recognized risk frameworks. It ships two ways from one rule set:

- **Claude Agent Skill / Claude Code plugin**: `skills/drimt-security-scan/` (plus a `/drimt-security:scan` command).
- **GitHub agent**: a Copilot custom agent (`.github/agents/drimt-security.agent.md`) and a reusable GitHub Action (`action.yml`) that outputs SARIF for code scanning and posts a PR comment summary.

The scanner needs only Python 3.10+ (standard library). When [Trivy](https://github.com/aquasecurity/trivy), [Checkov](https://github.com/bridgecrewio/checkov), [Semgrep](https://github.com/semgrep/semgrep) or [Gitleaks](https://github.com/gitleaks/gitleaks) are installed, it runs them too and merges their results into the same framework-mapped report.

## What it detects

| Area | Inputs | Example checks |
|---|---|---|
| Cloud IaC | Terraform (`.tf`), CloudFormation (YAML/JSON) for AWS, Azure, GCP | public buckets/blobs, 0.0.0.0/0 on SSH/RDP/DB ports, public databases, unencrypted storage, IAM `*`, CloudTrail gaps, KMS rotation, IMDSv1, public EKS, legacy ABAC, hardcoded provider keys |
| Kubernetes | manifests, Helm charts (rendered with `helm` if installed, built-in templating otherwise) | privileged, privilege escalation, root, host namespaces, hostPath/docker.sock, capabilities, limits, unpinned images, literal secrets, RBAC wildcards, cluster-admin, anonymous bindings, public LoadBalancers, missing NetworkPolicy |
| Containers | Dockerfile, docker-compose | root user, unpinned base, `curl \| sh`, secrets in ENV/ARG, privileged, docker.sock, host network, dangerous caps, seccomp disabled |
| CI/CD | GitHub Actions workflows | `pull_request_target` pwn requests, script injection, unpinned actions, `write-all`, unsecure commands, self-hosted runners on PRs |
| Secrets | every text file | AWS, GitHub, GitLab, Slack, Stripe, Google, OpenAI/Anthropic/Hugging Face, Azure, DB URLs, JWTs, private keys, generic high-entropy assignments (always redacted in output) |
| Dependencies | npm/yarn/pnpm, pip/poetry/uv/Pipfile, Go, Ruby, Cargo, Composer, Maven | known vulnerabilities via [OSV.dev](https://osv.dev) (`--osv`) or a bundled offline advisory set; unpinned requirements |
| App code | Python, JS/TS, Java/Kotlin, Go, PHP, Ruby, C# | SQLi, command injection, eval, unsafe deserialization, weak crypto, TLS verification off, CORS `*`, JWT `none`/unverified, XSS sinks, SSRF, path traversal, mass assignment, open redirect, debug mode |
| LLM apps | Python, JS/TS | prompt injection, model output executed, excessive agency (shell/REPL tools), `trust_remote_code`, pickle model loading, secrets in system prompts, unbounded tokens |

Every finding carries:

- OWASP Top 10 **2021** and **2025**
- OWASP **API Security** Top 10 (2023), OWASP Top 10 for **LLM Applications** (2025), OWASP **Kubernetes** Top 10, where relevant
- **CIS Benchmarks** (Docker, Kubernetes, AWS, Azure, GCP, EKS/GKE/AKS)
- **CWE** IDs, and **MITRE ATT&CK** techniques where they apply
- severity (critical → info) and remediation guidance

The full rule list with mappings is in [`skills/drimt-security-scan/references/rules.md`](skills/drimt-security-scan/references/rules.md). [`references/frameworks.md`](skills/drimt-security-scan/references/frameworks.md) describes how external-tool findings get mapped and lists what static analysis can't decide, such as object-level authorization and RAG tenant isolation.

## Quick start (CLI)

```bash
python3 skills/drimt-security-scan/scripts/drimt_scan.py scan . --out-dir drimt-report
# -> drimt-report/drimt-report.md, drimt-report.json, drimt-report.sarif
```

| Option | Purpose |
|---|---|
| `--format md,json,sarif,pr` | Report formats (`pr` = PR comment Markdown) |
| `--min-severity medium` | Drop lower-severity findings |
| `--fail-on high` | Exit 1 if findings at/above this severity exist (default `none`) |
| `--external auto\|none\|trivy,semgrep` | External scanners to use (default: whatever is installed) |
| `--osv` | Query OSV.dev for complete dependency coverage (network) |
| `--exclude GLOB` | Exclude paths (repeatable); `.drimtignore` in the target is also read |
| `--scanners secrets,terraform,...` | Restrict built-in scanners |
| `--stdout md\|json` | Print the full report to stdout |

Other commands: `rules [--format json]` lists the catalog, `tools` shows which external scanners are available, `pr-comment --report drimt-report.json --pr N` creates or updates the sticky PR comment.

To suppress a false positive, add `# drimt:ignore RULE-ID` (or a bare `drimt:ignore`) on the line or the line above. To skip whole paths, list them in `.drimtignore`.

## Install for Claude

### Claude Code plugin (recommended)

```text
/plugin marketplace add drimt/drimt-agent
/plugin install drimt-security@drimt
```

This installs the `drimt-security-scan` skill (Claude uses it automatically for security-review requests) and the `/drimt-security:scan [path]` command. The repository is private, so your git credentials must have read access to it.

### Copy the skill

```bash
git clone --branch v1 https://github.com/drimt/drimt-agent
cp -r drimt-agent/skills/drimt-security-scan ~/.claude/skills/        # personal
# or: cp -r drimt-agent/skills/drimt-security-scan <project>/.claude/skills/   # per project
```

### Claude apps / API

Zip the `skills/drimt-security-scan` folder (the zip must contain the folder with `SKILL.md` at its top level) and upload it as a custom skill in Claude's settings, or through the Skills API. Code execution must be enabled because the skill runs `scripts/drimt_scan.py`.

## Install for GitHub

### GitHub Action (CI, SARIF, PR comment)

```yaml
name: security
on:
  pull_request:
  push:
    branches: [main]

permissions:
  contents: read
  security-events: write   # SARIF upload to code scanning
  pull-requests: write     # PR comment

jobs:
  drimt:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
      # Optional: add established scanners; drimt picks them up automatically.
      # - uses: aquasecurity/setup-trivy@<sha>
      - uses: drimt/drimt-agent@v1
        with:
          fail-on: high
          install-scanners: checkov,semgrep   # optional
```

| Input | Default | Description |
|---|---|---|
| `path` | `.` | Directory or file to scan |
| `fail-on` | `high` | Fail the job at/above this severity (`none` to never fail) |
| `min-severity` | `low` | Drop findings below this severity |
| `external-scanners` | `auto` | `auto`, `none`, or a list such as `trivy,semgrep` |
| `install-scanners` | `""` | pip-install `checkov` and/or `semgrep` first, at the versions pinned in [`requirements-scanners.txt`](requirements-scanners.txt) |
| `osv` | `true` | Use OSV.dev for dependency vulnerabilities |
| `exclude` | `""` | Globs to exclude (newline- or comma-separated) |
| `upload-sarif` | `true` | Upload to GitHub code scanning |
| `sarif-category` | `drimt` | Code scanning category |
| `comment-on-pr` | `true` | Sticky PR summary comment |
| `upload-artifact` | `true` | Upload the report directory as an artifact |
| `job-summary` | `true` | Write the Markdown report to the job summary |

Outputs: `total`, `critical`, `high`, `medium`, `low`, `sarif-file`, `json-file`, `markdown-file`.

Notes:

- Checkov and Semgrep bring their own pinned dependencies. As of Checkov 3.4.14 and Semgrep 1.189.0 (the latest releases), pip-audit reports two high-severity advisories that can't be fixed from here. One is CVE-2024-23342 in `ecdsa`, a Checkov dependency: a Minerva timing side channel with no upstream fix. The other is CVE-2026-115563 in `mcp`, which Semgrep pins to 1.29.0 (fixed in 1.30.0) and which affects only its MCP server and OAuth client. A scan exercises neither code path. Both are only installed when you opt in with `install-scanners`.
- Code scanning on private repositories requires GitHub Advanced Security (GitHub Code Security). If it isn't available, the SARIF upload step is allowed to fail and the PR comment, job summary and artifact still work. Set `upload-sarif: false` to skip it.
- On PRs from forks the token is read-only, so the comment is skipped with a log message.
- To use this action from other repositories while this repo is private, enable *Settings → Actions → General → Access* for the organization.
- SARIF results include `security-severity` and tags such as `owasp-2025-a02`, `owasp-llm-llm01`, `owasp-k8s-k01`, `external/cwe/cwe-798` and `mitre-attack-t1611`, so alerts can be filtered by framework in the Security tab.

#### Versioning

Releases follow [semantic versioning](https://semver.org/) and are listed in [CHANGELOG.md](CHANGELOG.md).

| Reference | What you get |
|---|---|
| `drimt/drimt-agent@v1` | The latest `1.x.y` release. The `v1` tag moves forward with each backward-compatible release, so you get new rules and fixes without changing your workflow. |
| `drimt/drimt-agent@v1.0.0` | Exactly that release. Release tags never move. |
| `drimt/drimt-agent@<commit-sha>` | Exactly that commit. This is the most reproducible option and is what supply-chain policies (and drimt's own `GHA-UNPINNED-ACTION` rule) recommend: `uses: drimt/drimt-agent@<sha> # v1.0.0`. |

New rules in a minor release can surface new findings and therefore fail a `fail-on` gate that passed before. Pin to an exact tag or SHA if you need fully repeatable results. Breaking changes to inputs, outputs, rule IDs or the report formats only ship in a new major version (`v2`).

### GitHub Copilot custom agent

Copy [`.github/agents/drimt-security.agent.md`](.github/agents/drimt-security.agent.md) into the target repository's `.github/agents/` directory, or into `agents/` of your organization's `.github-private` repository to share it org-wide. Then pick **drimt-security** from the agent list when assigning an issue to Copilot or starting a Copilot agent task. The agent runs the scanner (cloning it into `/tmp` if the repository doesn't vendor `skills/drimt-security-scan`), verifies findings, reports them with framework mappings and applies fixes on request.

## Repository layout

```text
skills/drimt-security-scan/
  SKILL.md                     Claude skill (frontmatter + workflow)
  scripts/drimt_scan.py        CLI entry point
  scripts/drimt/catalog.py     the single rule catalog (severity, mappings, remediation)
  scripts/drimt/frameworks.py  OWASP/API/LLM/K8s/CIS/CWE/ATT&CK taxonomy + CWE fallback
  scripts/drimt/scanners/      secrets, docker, kubernetes(+helm), cloud (terraform+cfn), github_actions, dependencies, code
  scripts/drimt/external.py    Trivy / Checkov / Semgrep / Gitleaks orchestration and normalization
  scripts/drimt/report.py      Markdown, JSON, SARIF 2.1.0, PR comment
  scripts/drimt/data/          bundled offline advisories
  references/                  rules.md, frameworks.md, remediation.md
.claude-plugin/                plugin.json + marketplace.json (Claude Code)
commands/scan.md               /drimt-security:scan command
.github/agents/                Copilot custom agent
action.yml                     reusable composite GitHub Action
tests/                         unit + end-to-end tests with vulnerable and clean fixtures
socket.yml                     tells Socket to ignore tests/fixtures/
CHANGELOG.md                   release notes
requirements-dev.txt           pinned test dependencies (pytest, PyYAML)
requirements-scanners.txt      pinned Checkov/Semgrep versions for `install-scanners`
.github/dependabot.yml         weekly updates for actions and pinned Python packages
LICENSE                        proprietary license (copy in skills/drimt-security-scan/LICENSE.txt)
```

## Development

```bash
python3 -m pip install -c requirements-dev.txt pytest pyyaml
python3 -m pytest -q tests                      # or: python3 -m unittest discover -s tests -t .
DRIMT_PURE_YAML=1 python3 -m pytest -q tests    # force the built-in YAML parser even if PyYAML is installed
python3 skills/drimt-security-scan/scripts/drimt_scan.py rules > skills/drimt-security-scan/references/rules.md
```

Dependency manifests under `tests/fixtures/` are committed as `<name>.fixture` (for example `go.mod.fixture`), so Socket, Dependabot and the GitHub dependency graph don't report their intentionally vulnerable pins as this repository's dependencies. The tests copy each fixture tree to a temporary directory with the real names. To scan the fixtures by hand, run `python3 tests/fixturetree.py tests/fixtures/vulnerable /tmp/vulnerable` and scan `/tmp/vulnerable`.

To add a rule, register it in `catalog.py` with its mappings and remediation, emit it from a scanner with `make_finding(...)`, add a vulnerable fixture plus a test assertion, and regenerate `rules.md` (a test fails if that file is stale).

## Limitations

- The built-in rules are pattern-based and optimized for zero setup. They're not a replacement for dataflow-aware SAST (Semgrep, CodeQL) or full SCA, and drimt orchestrates those when they're present. Treat built-in code findings as leads to verify.
- The bundled advisory set is intentionally small. Use `--osv` (on by default in the Action) or Trivy for complete dependency coverage.
- Without the `helm` binary, Helm charts are rendered with a best-effort subset of Go templating (`.Values` lookups, `toYaml | nindent`, `default`).
- Findings from external tools are deduplicated against built-in findings only when they hit the same line with the same CWE, so overlapping IaC checks from several tools can appear more than once.

## License

Copyright (c) 2026 Drimt. All rights reserved.

This is proprietary commercial software. You may use it only under a separate written commercial agreement with Drimt. Redistribution or modification is not allowed without Drimt's written permission. The full terms are in [LICENSE](LICENSE), and a copy ships inside the skill folder as [`skills/drimt-security-scan/LICENSE.txt`](skills/drimt-security-scan/LICENSE.txt). The optional external scanners drimt can run (Trivy, Checkov, Semgrep, Gitleaks) and OSV.dev are separate products under their own licenses and terms.

# Changelog

All notable changes to this project are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and versions follow [Semantic Versioning](https://semver.org/). Use `drimt/drimt-agent@v1` for the latest 1.x release, or pin `@v1.0.0` or a commit SHA.

## [1.0.0] - 2026-12-10

First release.

### Added

- Zero-dependency scanner (Python 3.10+ standard library) with one rule catalog of 80+ rules, shared by every distribution target. Each rule has a severity, remediation, and mappings to OWASP Top 10 2021 and 2025, OWASP API Security Top 10 2023, OWASP Top 10 for LLM Applications 2025, OWASP Kubernetes Top 10, CIS Benchmarks (Docker, Kubernetes, AWS, Azure, GCP), CWE and MITRE ATT&CK.
- Built-in scanners:
  - Terraform and CloudFormation (AWS, Azure, GCP)
  - Kubernetes manifests and Helm charts (uses `helm template` when installed, best-effort rendering otherwise)
  - Dockerfiles and docker-compose
  - GitHub Actions workflows
  - Hardcoded secrets (always redacted in output)
  - Vulnerable dependencies across 12 lockfile and manifest formats, via OSV.dev or a bundled offline advisory set
  - Application code and LLM application patterns
- Runs Trivy, Checkov, Semgrep and Gitleaks when they're installed. Their results are normalized into the same framework-mapped findings and duplicates of built-in findings are dropped.
- Reports in Markdown, JSON and SARIF 2.1.0 (with `security-severity` and framework tags for filtering in code scanning), plus a sticky PR summary comment.
- Suppression with `drimt:ignore [RULE-ID]` comments and a `.drimtignore` file.
- Claude Agent Skill `drimt-security-scan`, Claude Code plugin `drimt-security` with marketplace `drimt`, and the `/drimt-security:scan` command.
- GitHub composite Action (`drimt/drimt-agent@v1`): SARIF upload, PR comment, job summary, report artifact and a `fail-on` severity gate (default `high`).
- GitHub Copilot custom agent `drimt-security`.
- Pinned dependencies: actions pinned to the commit SHAs of their latest releases (checkout v7.0.1, setup-python v7.1.0, codeql-action upload-sarif v4.39.6, upload-artifact v7.0.2); Checkov 3.4.14 and Semgrep 1.189.0 for `install-scanners`; pytest 9.2.0 and PyYAML 6.0.4 for tests. Dependabot keeps them current.
- Proprietary commercial license (`LICENSE`).

[1.0.0]: https://github.com/drimt/drimt-agent/releases/tag/v1.0.0

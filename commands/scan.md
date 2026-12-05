---
description: Run a framework-mapped security risk scan (IaC, containers, CI, secrets, dependencies, app/LLM code) and summarize verified risks
argument-hint: "[path] [--osv] [--min-severity medium]"
---

Use the `drimt-security-scan` skill to assess security risk in `$ARGUMENTS` (default: the current repository root).

Run `python3 ${CLAUDE_PLUGIN_ROOT}/skills/drimt-security-scan/scripts/drimt_scan.py scan <path> --out-dir drimt-report` with any extra flags from the arguments, then follow the skill's triage and reporting workflow: verify the critical/high findings in the code, present a severity-ranked summary with OWASP/CIS/CWE/ATT&CK mappings and concrete fixes, list the review questions for risks that static analysis cannot assess, and offer to apply fixes.

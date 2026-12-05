# Framework mapping

Every built-in rule declares its mapping once in `scripts/drimt/catalog.py`. Findings carry the expanded labels in `frameworks`:

| Key | Framework | Version referenced |
|---|---|---|
| `owasp_top10_2021` | OWASP Top 10 | 2021 |
| `owasp_top10_2025` | OWASP Top 10 | 2025 (A03 Software Supply Chain Failures, A10 Mishandling of Exceptional Conditions; SSRF folded into A01) |
| `owasp_api_2023` | OWASP API Security Top 10 | 2023 |
| `owasp_llm_2025` | OWASP Top 10 for LLM Applications | 2025 |
| `owasp_k8s_top10` | OWASP Kubernetes Top 10 | 2022 |
| `cis_benchmarks` | CIS Benchmarks | Docker 1.6, Kubernetes 1.9, AWS Foundations 3.0, Azure Foundations 2.x, GCP Foundations 3.0, EKS/GKE/AKS (control numbers shift between benchmark releases; treat them as pointers) |
| `cwe` | MITRE CWE | 4.x |
| `mitre_attack` | MITRE ATT&CK Enterprise (incl. Cloud and Containers matrices) | v15+ |

## External scanner findings

Findings from Trivy, Checkov, Semgrep and Gitleaks are mapped by:

1. **Type defaults.** Dependency vulnerabilities inherit `DEP-VULNERABLE` mapping (A06:2021 / A03:2025 / API10 / LLM03 / K02); secrets inherit `SECRET-GENERIC`; IaC misconfigurations inherit the mapping for their technology (Kubernetes → K01, cloud → A05:2021 / A02:2025) and a CIS family pointer from the check ID prefix (`CKV_AWS_*`, `KSV*`, `DS*`...).
2. **CWE.** Any CWE on the finding is mapped to OWASP 2021/2025 categories via `CWE_TO_OWASP` in `scripts/drimt/frameworks.py` (derived from OWASP's published CWE lists per category).

When a built-in rule and an external tool report the same issue on the same line (same rule or CWE), the built-in finding is kept because its mapping is curated.

## Not statically detectable (ask about these)

Static analysis of source and configuration cannot decide the following. Raise them as review questions in the report:

| Framework item | What to ask / check manually |
|---|---|
| API1 BOLA, API5 BFLA, A01 Broken Access Control | Is every object/function access checked against the caller's identity and role server-side? |
| API6 Sensitive Business Flows, API4 rate limits | Are signup/checkout/OTP flows rate limited and protected against automation? |
| API9 Improper Inventory | Are old API versions, staging hosts and undocumented endpoints inventoried and retired? |
| A04/A06 Insecure Design | Is there a threat model? Are abuse cases tested? |
| A09 Logging and Alerting | Are auth failures, privilege changes and admin actions logged centrally with alerts? |
| A10:2025 Exceptional Conditions | Do error paths fail closed? Are stack traces hidden from users? |
| LLM04 Data/Model Poisoning, LLM08 Vector/Embedding Weaknesses | Are training/RAG sources trusted and access-controlled per tenant? Is retrieval filtered by the caller's permissions? |
| LLM09 Misinformation | Are outputs grounded with citations and reviewed where decisions have impact? |
| K04 Policy Enforcement, K05 Logging, K09/K10 Cluster Components | Is an admission controller (Kyverno/Gatekeeper/PSA) enforcing policy? Audit logging enabled? Control plane and nodes patched? |
| CIS account-level controls | Root MFA, password policy, Security Hub/Defender/SCC enablement live in the cloud account, not the repo. Use Prowler/ScoutSuite against the account. |

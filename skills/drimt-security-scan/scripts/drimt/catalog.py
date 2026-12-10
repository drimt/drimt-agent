"""The single rule catalog shared by the CLI, Claude skill, Copilot agent and GitHub Action.

Each rule declares its framework mapping once; scanners only reference rule ids.
Short codes are expanded by :mod:`drimt.frameworks`.
"""
from __future__ import annotations

from dataclasses import dataclass, field

from . import frameworks
from .models import Finding


@dataclass
class Rule:
    id: str
    title: str
    severity: str
    category: str
    remediation: str
    mapping: dict = field(default_factory=dict)
    references: list = field(default_factory=list)

    @property
    def frameworks(self) -> dict:
        return frameworks.expand(self.mapping)


RULES: dict[str, Rule] = {}


def R(id, title, severity, category, remediation, refs=None, **mapping):
    RULES[id] = Rule(id, title, severity, category, remediation, mapping, refs or [])


# ---------------------------------------------------------------- secrets
_SECRET = dict(owasp2021="A07", owasp2025="A07", api="API2", k8s="K08", cwe=798, attack="T1552.001")
_SECRET_FIX = ("Remove the secret from source, rotate/revoke it immediately (it is in git history), "
               "and load it at runtime from a secret manager (AWS Secrets Manager, Azure Key Vault, "
               "GCP Secret Manager, Vault, GitHub encrypted secrets).")
R("SECRET-AWS-ACCESS-KEY", "AWS access key ID committed", "critical", "secrets", _SECRET_FIX, **{**_SECRET, "attack": ["T1552.001", "T1078.004"]})
R("SECRET-AWS-SECRET-KEY", "AWS secret access key committed", "critical", "secrets", _SECRET_FIX, **{**_SECRET, "attack": ["T1552.001", "T1078.004"]})
R("SECRET-PRIVATE-KEY", "Private key committed", "critical", "secrets", _SECRET_FIX, **{**_SECRET, "cwe": [321, 798], "attack": "T1552.004"})
R("SECRET-GITHUB-TOKEN", "GitHub token committed", "critical", "secrets", _SECRET_FIX, **{**_SECRET, "attack": ["T1552.001", "T1528"]})
R("SECRET-GITLAB-TOKEN", "GitLab token committed", "critical", "secrets", _SECRET_FIX, **_SECRET)
R("SECRET-SLACK-TOKEN", "Slack token or webhook committed", "high", "secrets", _SECRET_FIX, **_SECRET)
R("SECRET-STRIPE-KEY", "Stripe live secret key committed", "critical", "secrets", _SECRET_FIX, **_SECRET)
R("SECRET-GOOGLE-API-KEY", "Google API key committed", "high", "secrets", _SECRET_FIX, **_SECRET)
R("SECRET-AI-PROVIDER-KEY", "AI provider API key committed (OpenAI/Anthropic/HuggingFace)", "critical", "secrets", _SECRET_FIX, **{**_SECRET, "llm": ["LLM02", "LLM10"]})
R("SECRET-SAAS-TOKEN", "SaaS API token committed (npm, SendGrid, Twilio, etc.)", "high", "secrets", _SECRET_FIX, **_SECRET)
R("SECRET-AZURE-STORAGE-KEY", "Azure storage account key committed", "critical", "secrets", _SECRET_FIX, **_SECRET)
R("SECRET-DB-URL-CREDENTIALS", "Connection string with embedded credentials", "high", "secrets", _SECRET_FIX, **_SECRET)
R("SECRET-JWT", "JSON Web Token committed", "medium", "secrets", _SECRET_FIX, **{**_SECRET, "attack": "T1528"})
R("SECRET-GENERIC", "Hardcoded password or secret assignment", "high", "secrets", _SECRET_FIX, **{**_SECRET, "cwe": [798, 259]})

# ---------------------------------------------------------------- Dockerfile
_DKR = dict(owasp2021="A05", owasp2025="A02", k8s="K01")
R("DOCKER-ROOT-USER", "Container runs as root (no non-root USER)", "medium", "dockerfile",
  "Create an unprivileged user and switch to it with `USER <uid>` in the final stage.",
  **{**_DKR, "cis": "CIS Docker 4.1", "cwe": 250, "attack": "T1611"})
R("DOCKER-LATEST-TAG", "Base image not pinned (latest or no tag)", "medium", "dockerfile",
  "Pin base images to a specific version and ideally an immutable digest (`image:1.2.3@sha256:...`).",
  **{**_DKR, "owasp2021": "A08", "owasp2025": "A03", "k8s": "K02", "llm": None, "cis": "CIS Docker 4.2", "cwe": 1357, "attack": "T1195.002"})
R("DOCKER-ADD-INSTEAD-OF-COPY", "ADD used instead of COPY", "low", "dockerfile",
  "Use `COPY` for local files; `ADD` auto-extracts archives and fetches URLs.",
  **{**_DKR, "cis": "CIS Docker 4.9", "cwe": 829})
R("DOCKER-REMOTE-FETCH-EXEC", "Remote script piped to a shell during build", "high", "dockerfile",
  "Download artifacts with a pinned version, verify a checksum/signature, then execute.",
  **{**_DKR, "owasp2021": "A08", "owasp2025": "A03", "k8s": "K02", "cwe": 494, "attack": "T1195.002"})
R("DOCKER-SECRET-IN-ENV", "Secret baked into image via ENV/ARG", "high", "dockerfile",
  "Use BuildKit secrets (`RUN --mount=type=secret`) or inject at runtime; ENV/ARG persist in image layers.",
  **{**_SECRET, "cis": "CIS Docker 4.10"})
R("DOCKER-SSH-EXPOSED", "SSH port exposed from container", "medium", "dockerfile",
  "Do not run sshd in containers; use `docker exec`/`kubectl exec` for debugging.",
  **{**_DKR, "cwe": 668, "attack": "T1021.004"})
R("DOCKER-WORLD-WRITABLE", "World-writable permissions (chmod 777)", "medium", "dockerfile",
  "Grant the minimal permissions required (e.g. 750/640) to a specific user/group.",
  **{**_DKR, "owasp2021": "A01", "owasp2025": "A01", "cwe": 732})
R("DOCKER-NO-HEALTHCHECK", "No HEALTHCHECK instruction", "info", "dockerfile",
  "Add a HEALTHCHECK (or rely on orchestrator probes) so unhealthy containers are restarted.",
  **{**_DKR, "cis": "CIS Docker 4.6", "cwe": 693})

# ---------------------------------------------------------------- docker-compose
R("COMPOSE-PRIVILEGED", "Compose service runs privileged", "critical", "compose",
  "Remove `privileged: true`; grant only the specific capabilities required via `cap_add`.",
  **{**_DKR, "cis": "CIS Docker 5.4", "cwe": 250, "attack": "T1611"})
R("COMPOSE-DOCKER-SOCKET", "Docker socket mounted into container", "critical", "compose",
  "Never mount /var/run/docker.sock; it grants root on the host. Use a rootless builder or socket proxy.",
  **{**_DKR, "cis": "CIS Docker 5.31", "cwe": 250, "attack": ["T1611", "T1552.007"]})
R("COMPOSE-HOST-NAMESPACE", "Compose service shares host network/PID/IPC namespace", "high", "compose",
  "Remove `network_mode: host`, `pid: host` and `ipc: host`; publish only needed ports.",
  **{**_DKR, "k8s": ["K01", "K07"], "cis": ["CIS Docker 5.9", "CIS Docker 5.15", "CIS Docker 5.16"], "cwe": 668, "attack": "T1611"})
R("COMPOSE-DANGEROUS-CAPS", "Dangerous Linux capabilities added", "high", "compose",
  "Drop all capabilities (`cap_drop: [ALL]`) and add back only what is required; never SYS_ADMIN/ALL.",
  **{**_DKR, "cis": "CIS Docker 5.3", "cwe": 250, "attack": "T1611"})
R("COMPOSE-SECCOMP-DISABLED", "Seccomp/AppArmor confinement disabled", "high", "compose",
  "Remove `seccomp:unconfined`/`apparmor:unconfined` from `security_opt`.",
  **{**_DKR, "cis": ["CIS Docker 5.1", "CIS Docker 5.21"], "cwe": 693, "attack": "T1611"})
R("COMPOSE-SECRET-IN-ENV", "Secret hardcoded in compose environment", "high", "compose",
  "Reference secrets via `secrets:` or an untracked .env file; never commit literal values.",
  **_SECRET)
R("COMPOSE-LATEST-TAG", "Compose image not pinned", "low", "compose",
  "Pin images to a version tag and digest.",
  **{**_DKR, "owasp2021": "A08", "owasp2025": "A03", "k8s": "K02", "cwe": 1357, "attack": "T1195.002"})

# ---------------------------------------------------------------- Kubernetes / Helm
_K8S = dict(owasp2021="A05", owasp2025="A02", k8s="K01")
R("K8S-PRIVILEGED", "Privileged container", "critical", "kubernetes",
  "Set `securityContext.privileged: false` and enforce the `restricted` Pod Security Standard.",
  **{**_K8S, "cis": "CIS Kubernetes 5.2.2", "cwe": 250, "attack": "T1611"})
R("K8S-PRIV-ESCALATION", "allowPrivilegeEscalation not disabled", "medium", "kubernetes",
  "Set `securityContext.allowPrivilegeEscalation: false` on every container.",
  **{**_K8S, "cis": "CIS Kubernetes 5.2.6", "cwe": 269, "attack": "T1068"})
R("K8S-RUN-AS-ROOT", "Container may run as root", "medium", "kubernetes",
  "Set `runAsNonRoot: true` and a non-zero `runAsUser` at pod or container level.",
  **{**_K8S, "cis": "CIS Kubernetes 5.2.7", "cwe": 250, "attack": "T1611"})
R("K8S-HOST-NAMESPACE", "Pod shares host network/PID/IPC namespace", "high", "kubernetes",
  "Remove `hostNetwork`, `hostPID` and `hostIPC` unless the workload is a vetted node agent.",
  **{**_K8S, "k8s": ["K01", "K07"], "cis": ["CIS Kubernetes 5.2.3", "CIS Kubernetes 5.2.4", "CIS Kubernetes 5.2.5"], "cwe": 668, "attack": "T1611"})
R("K8S-HOSTPATH", "hostPath volume mounted", "high", "kubernetes",
  "Use PersistentVolumes/emptyDir/CSI instead of hostPath; never mount the container runtime socket.",
  **{**_K8S, "cis": "CIS Kubernetes 5.2.12", "cwe": 668, "attack": ["T1611", "T1552.007"]})
R("K8S-DANGEROUS-CAPS", "Dangerous capabilities added", "high", "kubernetes",
  "Drop ALL capabilities and add back only what is needed (never SYS_ADMIN, NET_ADMIN, ALL).",
  **{**_K8S, "cis": ["CIS Kubernetes 5.2.8", "CIS Kubernetes 5.2.9"], "cwe": 250, "attack": "T1611"})
R("K8S-CAPS-NOT-DROPPED", "Capabilities not dropped (missing drop: [ALL])", "low", "kubernetes",
  "Add `securityContext.capabilities.drop: [\"ALL\"]`.",
  **{**_K8S, "cis": "CIS Kubernetes 5.2.9", "cwe": 250})
R("K8S-WRITABLE-ROOTFS", "Root filesystem is writable", "low", "kubernetes",
  "Set `readOnlyRootFilesystem: true` and mount emptyDir for paths that need writes.",
  **{**_K8S, "cwe": 732})
R("K8S-NO-RESOURCE-LIMITS", "No CPU/memory limits", "medium", "kubernetes",
  "Set `resources.requests` and `resources.limits` for CPU and memory; add a LimitRange per namespace.",
  **{**_K8S, "api": "API4", "cwe": 770, "attack": "T1499"})
R("K8S-IMAGE-NOT-PINNED", "Container image not pinned (latest/no tag)", "medium", "kubernetes",
  "Pin images by version and digest; enforce with an admission policy (Kyverno/Gatekeeper).",
  **{**_K8S, "owasp2021": "A08", "owasp2025": "A03", "k8s": "K02", "cwe": 1357, "attack": "T1195.002"})
R("K8S-SECRET-IN-ENV", "Secret value hardcoded in container env", "high", "kubernetes",
  "Use `valueFrom.secretKeyRef` (ideally backed by an external secret store) instead of literal values.",
  **{**_SECRET, "cis": "CIS Kubernetes 5.4.1"})
R("K8S-SA-TOKEN-AUTOMOUNT", "Service account token auto-mounted", "low", "kubernetes",
  "Set `automountServiceAccountToken: false` unless the pod calls the Kubernetes API.",
  **{**_K8S, "k8s": ["K01", "K06"], "cis": "CIS Kubernetes 5.1.6", "cwe": 284, "attack": "T1528"})
R("K8S-NO-SECCOMP", "Seccomp profile not set", "low", "kubernetes",
  "Set `securityContext.seccompProfile.type: RuntimeDefault`.",
  **{**_K8S, "cis": "CIS Kubernetes 5.7.2", "cwe": 693})
R("K8S-DEFAULT-NAMESPACE", "Workload deployed to the default namespace", "info", "kubernetes",
  "Deploy workloads into dedicated namespaces with their own RBAC, quotas and network policies.",
  **{**_K8S, "k8s": ["K01", "K07"], "cis": "CIS Kubernetes 5.7.4", "cwe": 668})
R("K8S-RBAC-WILDCARD", "RBAC rule grants wildcard access", "high", "kubernetes",
  "Replace `*` in apiGroups/resources/verbs with the explicit minimum set.",
  **{**_K8S, "owasp2021": "A01", "owasp2025": "A01", "k8s": "K03", "api": "API5", "cis": "CIS Kubernetes 5.1.3", "cwe": 269, "attack": "T1078.004"})
R("K8S-RBAC-SECRETS", "RBAC role can read Secrets", "medium", "kubernetes",
  "Restrict get/list/watch on secrets to the specific workloads that need it (use resourceNames).",
  **{**_K8S, "owasp2021": "A01", "owasp2025": "A01", "k8s": ["K03", "K08"], "cis": "CIS Kubernetes 5.1.2", "cwe": 269, "attack": "T1552.007"})
R("K8S-CLUSTER-ADMIN-BINDING", "Binding to cluster-admin", "high", "kubernetes",
  "Avoid binding cluster-admin; create a least-privilege ClusterRole/Role instead.",
  **{**_K8S, "owasp2021": "A01", "owasp2025": "A01", "k8s": "K03", "api": "API5", "cis": "CIS Kubernetes 5.1.1", "cwe": 269, "attack": "T1078.004"})
R("K8S-ANONYMOUS-BINDING", "RBAC binding grants access to anonymous/unauthenticated users", "critical", "kubernetes",
  "Remove `system:anonymous` and `system:unauthenticated` subjects from all bindings.",
  **{**_K8S, "owasp2021": "A07", "owasp2025": "A07", "k8s": ["K03", "K06"], "api": "API2", "cwe": 306, "attack": "T1190"})
R("K8S-PUBLIC-LOADBALANCER", "LoadBalancer service without source ranges", "medium", "kubernetes",
  "Set `loadBalancerSourceRanges`, use an internal LB annotation, or front the service with an authenticated ingress.",
  **{**_K8S, "k8s": "K07", "api": "API8", "cwe": 668, "attack": "T1190"})
R("K8S-NO-NETWORK-POLICY", "Workloads defined but no NetworkPolicy found", "low", "kubernetes",
  "Add a default-deny NetworkPolicy per namespace and explicitly allow required traffic.",
  **{**_K8S, "k8s": "K07", "cwe": 284})

# ---------------------------------------------------------------- Cloud (Terraform + CloudFormation share these)
_CLOUD = dict(owasp2021="A05", owasp2025="A02")
R("CLOUD-HARDCODED-CREDENTIALS", "Cloud provider credentials hardcoded in IaC", "critical", "cloud",
  "Use environment credentials, instance roles/workload identity or OIDC federation; never literal keys.",
  **{**_SECRET, "cis": "CIS AWS 1.4", "attack": ["T1552.001", "T1078.004"]})
R("AWS-S3-PUBLIC-ACL", "S3 bucket has a public ACL", "high", "cloud",
  "Use `private` ACL (or disable ACLs with BucketOwnerEnforced) and serve public content via CloudFront OAC.",
  **{**_CLOUD, "owasp2021": "A01", "owasp2025": "A01", "api": "API8", "cis": "CIS AWS 2.1.4", "cwe": 284, "attack": "T1530"})
R("AWS-S3-PUBLIC-POLICY", "S3 bucket policy allows any principal", "high", "cloud",
  "Restrict `Principal` to specific accounts/roles and add conditions (aws:SourceVpce, aws:PrincipalOrgID).",
  **{**_CLOUD, "owasp2021": "A01", "owasp2025": "A01", "cis": "CIS AWS 2.1.4", "cwe": 284, "attack": "T1530"})
R("AWS-S3-PUBLIC-ACCESS-BLOCK", "S3 Block Public Access disabled", "medium", "cloud",
  "Enable all four Block Public Access settings at bucket and account level.",
  **{**_CLOUD, "owasp2021": "A01", "owasp2025": "A01", "cis": "CIS AWS 2.1.4", "cwe": 284, "attack": "T1530"})
R("AWS-S3-NO-ENCRYPTION", "S3 bucket without explicit server-side encryption", "low", "cloud",
  "Configure SSE-KMS with a customer-managed key for sensitive buckets.",
  **{**_CLOUD, "owasp2021": "A02", "owasp2025": "A04", "cis": "CIS AWS 2.1.1", "cwe": 311})
R("CLOUD-NET-ADMIN-PORT-OPEN", "Admin/database port open to the internet", "high", "cloud",
  "Restrict ingress to known CIDRs or use SSM Session Manager / IAP / Bastion; never 0.0.0.0/0 on 22/3389/DB ports.",
  **{**_CLOUD, "api": "API8", "cis": ["CIS AWS 5.2", "CIS AWS 5.3", "CIS Azure 6.1", "CIS Azure 6.2", "CIS GCP 3.6", "CIS GCP 3.7"], "cwe": 284, "attack": ["T1133", "T1021.004", "T1021.001"]})
R("CLOUD-NET-ALL-TRAFFIC-OPEN", "All ports/protocols open to the internet", "high", "cloud",
  "Allow only the specific ports required, from specific sources.",
  **{**_CLOUD, "api": "API8", "cis": ["CIS AWS 5.2", "CIS Azure 6.1", "CIS GCP 3.6"], "cwe": 284, "attack": ["T1133", "T1190"]})
R("CLOUD-DB-PUBLIC", "Managed database publicly accessible", "high", "cloud",
  "Place databases in private subnets; set publicly_accessible=false / remove public authorized networks.",
  **{**_CLOUD, "owasp2021": "A01", "owasp2025": "A01", "api": "API8", "cis": ["CIS AWS 2.3.3", "CIS Azure 4.1.2", "CIS GCP 6.5"], "cwe": 284, "attack": "T1190"})
R("CLOUD-STORAGE-UNENCRYPTED", "Storage/database encryption at rest disabled", "medium", "cloud",
  "Enable encryption at rest (storage_encrypted / encrypted = true) with a customer-managed KMS key.",
  **{**_CLOUD, "owasp2021": "A02", "owasp2025": "A04", "cis": ["CIS AWS 2.2.1", "CIS AWS 2.3.1"], "cwe": 311})
R("CLOUD-IAM-WILDCARD", "IAM policy grants wildcard actions", "high", "cloud",
  "Grant explicit actions on explicit resources (least privilege); use IAM Access Analyzer to generate policies.",
  **{**_CLOUD, "owasp2021": "A01", "owasp2025": "A01", "api": "API5", "cis": "CIS AWS 1.16", "cwe": 269, "attack": ["T1078.004", "T1098"]})
R("CLOUD-IAM-ADMIN-ROLE", "Overly privileged primitive/admin role granted", "medium", "cloud",
  "Replace Owner/Editor/AdministratorAccess with narrowly scoped predefined or custom roles.",
  **{**_CLOUD, "owasp2021": "A01", "owasp2025": "A01", "api": "API5", "cis": ["CIS GCP 1.6", "CIS AWS 1.16"], "cwe": 269, "attack": "T1078.004"})
R("AWS-CLOUDTRAIL-WEAK", "CloudTrail not multi-region, not validated or disabled", "medium", "cloud",
  "Enable a multi-region trail with log file validation, KMS encryption and CloudWatch integration.",
  **{**_CLOUD, "owasp2021": "A09", "owasp2025": "A09", "k8s": None, "cis": ["CIS AWS 3.1", "CIS AWS 3.2"], "cwe": 778, "attack": "T1562.008"})
R("CLOUD-KMS-NO-ROTATION", "KMS key rotation disabled", "low", "cloud",
  "Enable automatic key rotation.",
  **{**_CLOUD, "owasp2021": "A02", "owasp2025": "A04", "cis": ["CIS AWS 3.6", "CIS GCP 1.10"], "cwe": 320})
R("AWS-IMDSV1-ENABLED", "EC2 instance metadata allows IMDSv1", "medium", "cloud",
  "Set `metadata_options { http_tokens = \"required\" }` (HttpTokens: required) to enforce IMDSv2.",
  **{**_CLOUD, "owasp2021": "A10", "owasp2025": "A01", "api": "API7", "cis": "CIS AWS 5.6", "cwe": 918, "attack": "T1552.005"})
R("CLOUD-K8S-PUBLIC-ENDPOINT", "Managed Kubernetes API endpoint public / insecure", "medium", "cloud",
  "Disable the public endpoint or restrict it with authorized CIDRs; enable RBAC and disable legacy ABAC.",
  **{**_CLOUD, "k8s": ["K06", "K09"], "cis": ["CIS EKS 5.4.2", "CIS GKE 5.6.3", "CIS AKS 5.4.1"], "cwe": 284, "attack": "T1133"})
R("AZURE-STORAGE-INSECURE", "Azure storage allows HTTP, old TLS or public blobs", "high", "cloud",
  "Require HTTPS only, set min_tls_version = TLS1_2 and disable nested public access.",
  **{**_CLOUD, "owasp2021": "A02", "owasp2025": "A04", "cis": ["CIS Azure 3.1", "CIS Azure 3.7", "CIS Azure 3.15"], "cwe": [319, 284], "attack": ["T1557", "T1530"]})
R("GCP-BUCKET-PUBLIC", "GCS bucket readable by allUsers/allAuthenticatedUsers", "high", "cloud",
  "Remove allUsers/allAuthenticatedUsers bindings and enable uniform bucket-level access + public access prevention.",
  **{**_CLOUD, "owasp2021": "A01", "owasp2025": "A01", "cis": "CIS GCP 5.1", "cwe": 284, "attack": "T1530"})
R("GCP-COMPUTE-INSECURE", "GCE instance uses full API scope or serial port", "medium", "cloud",
  "Use a dedicated service account with minimal scopes; disable serial port access.",
  **{**_CLOUD, "cis": ["CIS GCP 4.2", "CIS GCP 4.5"], "cwe": 269, "attack": "T1078.004"})
R("CFN-SECRET-PARAMETER", "CloudFormation secret parameter with default and no NoEcho", "high", "cloud",
  "Remove the Default, set `NoEcho: true`, or use a dynamic reference to Secrets Manager/SSM SecureString.",
  **_SECRET)

# ---------------------------------------------------------------- CI/CD (GitHub Actions)
_CI = dict(owasp2021="A08", owasp2025="A03")
R("GHA-PWN-REQUEST", "pull_request_target checks out untrusted PR code", "critical", "cicd",
  "Use `pull_request` for building untrusted code, or never check out/execute the PR head under pull_request_target.",
  **{**_CI, "cwe": [829, 94], "attack": ["T1195.002", "T1528"]})
R("GHA-SCRIPT-INJECTION", "Untrusted GitHub context interpolated into a script", "high", "cicd",
  "Pass untrusted values through `env:` and reference them as quoted shell variables (\"$TITLE\").",
  **{**_CI, "owasp2021": "A03", "owasp2025": "A05", "cwe": [78, 94], "attack": ["T1059", "T1195.002"]})
R("GHA-UNPINNED-ACTION", "Third-party action not pinned to a commit SHA", "medium", "cicd",
  "Pin third-party actions to a full 40-character commit SHA (with a version comment) and update via Dependabot.",
  **{**_CI, "cwe": 829, "attack": "T1195.002"})
R("GHA-WRITE-ALL", "Workflow grants write-all token permissions", "high", "cicd",
  "Declare least-privilege `permissions:` (default `contents: read`) at workflow and job level.",
  **{**_CI, "owasp2021": "A01", "owasp2025": "A01", "cwe": 250, "attack": "T1528"})
R("GHA-NO-PERMISSIONS", "Workflow does not restrict GITHUB_TOKEN permissions", "low", "cicd",
  "Add a top-level `permissions: { contents: read }` block and elevate per job only as needed.",
  **{**_CI, "owasp2021": "A05", "owasp2025": "A02", "cwe": 250, "attack": "T1528"})
R("GHA-UNSECURE-COMMANDS", "ACTIONS_ALLOW_UNSECURE_COMMANDS enabled", "high", "cicd",
  "Remove the variable; use $GITHUB_ENV and $GITHUB_PATH files instead of set-env/add-path.",
  **{**_CI, "owasp2021": "A03", "owasp2025": "A05", "cwe": 94, "attack": "T1059"})
R("GHA-CURL-PIPE-SHELL", "Remote script piped to a shell in CI", "medium", "cicd",
  "Pin the script version and verify its checksum before executing, or use a pinned action.",
  **{**_CI, "cwe": 494, "attack": "T1195.002"})
R("GHA-SELF-HOSTED-PR", "Self-hosted runner used on pull_request events", "medium", "cicd",
  "Use GitHub-hosted or ephemeral, isolated runners for workflows triggered by untrusted PRs.",
  **{**_CI, "cwe": 829, "attack": "T1195.002"})

# ---------------------------------------------------------------- dependencies
R("DEP-VULNERABLE", "Dependency with known vulnerability", "high", "dependencies",
  "Upgrade to the fixed version listed in the advisory (or later) and regenerate the lockfile.",
  **{"owasp2021": "A06", "owasp2025": "A03", "api": "API10", "llm": "LLM03", "k8s": "K02", "cwe": 1395, "attack": ["T1195.001", "T1190"]})
R("DEP-UNPINNED", "Python requirement not pinned to an exact version", "low", "dependencies",
  "Pin with `==` and hashes (`pip-compile --generate-hashes`) or use a lockfile (poetry/uv).",
  **{"owasp2021": "A08", "owasp2025": "A03", "llm": "LLM03", "cwe": 1357, "attack": "T1195.001"})

# ---------------------------------------------------------------- application code
_INJ = dict(owasp2021="A03", owasp2025="A05")
R("CODE-SQL-INJECTION", "SQL query built from string concatenation/formatting", "high", "code",
  "Use parameterized queries / prepared statements or an ORM query builder; never format user input into SQL.",
  **{**_INJ, "api": "API8", "cwe": 89, "attack": "T1190"})
R("CODE-COMMAND-INJECTION", "OS command built from strings / shell=True", "high", "code",
  "Call processes with an argument list and shell disabled; validate input against an allowlist.",
  **{**_INJ, "cwe": 78, "attack": ["T1059", "T1190"]})
R("CODE-EVAL", "Dynamic code evaluation (eval/exec/new Function)", "high", "code",
  "Remove eval of dynamic data; use safe parsers (json.loads, ast.literal_eval) or explicit dispatch tables.",
  **{**_INJ, "cwe": 95, "attack": "T1059"})
R("CODE-UNSAFE-DESERIALIZATION", "Unsafe deserialization of untrusted data", "high", "code",
  "Use data-only formats (JSON) or safe loaders (yaml.safe_load); never unpickle untrusted input.",
  **{"owasp2021": "A08", "owasp2025": "A08", "api": "API10", "cwe": 502, "attack": "T1190"})
R("CODE-WEAK-HASH", "Weak hash algorithm (MD5/SHA1)", "medium", "code",
  "Use SHA-256+ for integrity and Argon2id/bcrypt/scrypt for passwords.",
  **{"owasp2021": "A02", "owasp2025": "A04", "cwe": 328})
R("CODE-WEAK-CIPHER", "Weak cipher or ECB mode", "high", "code",
  "Use AES-GCM or ChaCha20-Poly1305 via a vetted library; never DES/RC4/ECB.",
  **{"owasp2021": "A02", "owasp2025": "A04", "cwe": 327})
R("CODE-TLS-VERIFY-DISABLED", "TLS certificate verification disabled", "high", "code",
  "Keep certificate verification on; add internal CAs to the trust store instead of disabling checks.",
  **{"owasp2021": "A07", "owasp2025": "A04", "api": "API10", "cwe": 295, "attack": "T1557"})
R("CODE-DEBUG-ENABLED", "Debug mode enabled", "medium", "code",
  "Disable debug mode in production builds; drive it from environment configuration defaulting to off.",
  **{"owasp2021": "A05", "owasp2025": "A02", "api": "API8", "cwe": [489, 215]})
R("CODE-CORS-WILDCARD", "CORS allows any origin", "medium", "code",
  "Allow an explicit list of trusted origins; never combine `*` with credentials.",
  **{"owasp2021": "A05", "owasp2025": "A02", "api": "API8", "cwe": 942})
R("CODE-JWT-NO-VERIFY", "JWT signature/expiry verification disabled or alg=none", "critical", "code",
  "Always verify signature with an explicit algorithm allowlist and validate exp/aud/iss.",
  **{"owasp2021": "A07", "owasp2025": "A07", "api": "API2", "cwe": 347, "attack": "T1550.001"})
R("CODE-XSS-SINK", "Unescaped HTML sink (possible XSS)", "medium", "code",
  "Use framework auto-escaping / textContent; sanitize with a vetted library (DOMPurify) if HTML is required.",
  **{**_INJ, "cwe": 79, "attack": "T1189"})
R("CODE-SSRF", "Outbound request to user-controlled URL (possible SSRF)", "high", "code",
  "Validate URLs against an allowlist of hosts/schemes, block private/metadata IP ranges, and disable redirects.",
  **{"owasp2021": "A10", "owasp2025": "A01", "api": "API7", "cwe": 918, "attack": ["T1190", "T1552.005"]})
R("CODE-PATH-TRAVERSAL", "File path built from user input (possible path traversal)", "high", "code",
  "Resolve paths and verify they stay within an allowed base directory; use safe_join/basename.",
  **{"owasp2021": "A01", "owasp2025": "A01", "api": "API1", "cwe": 22, "attack": "T1190"})
R("CODE-INSECURE-RANDOM", "Non-cryptographic RNG used for security value", "medium", "code",
  "Use `secrets`/`crypto.randomBytes`/`crypto.getRandomValues`/`SecureRandom` for tokens, keys and nonces.",
  **{"owasp2021": "A02", "owasp2025": "A04", "cwe": 338})
R("CODE-MASS-ASSIGNMENT", "Request body bound directly to a model (mass assignment)", "medium", "code",
  "Bind only an explicit allowlist of fields (DTO/serializer) and enforce property-level authorization.",
  **{"owasp2021": "A08", "owasp2025": "A01", "api": "API3", "cwe": 915})
R("CODE-OPEN-REDIRECT", "Redirect to user-controlled URL", "medium", "code",
  "Redirect only to relative paths or an allowlist of trusted hosts.",
  **{"owasp2021": "A01", "owasp2025": "A01", "cwe": 601})
R("CODE-SENSITIVE-LOG", "Sensitive value written to logs", "low", "code",
  "Never log secrets/passwords/tokens; use structured logging with redaction.",
  **{"owasp2021": "A09", "owasp2025": "A09", "llm": None, "cwe": 532})
R("CODE-GRAPHQL-INTROSPECTION", "GraphQL introspection explicitly enabled", "low", "code",
  "Disable introspection in production and maintain an API inventory.",
  **{"owasp2021": "A05", "owasp2025": "A02", "api": ["API8", "API9"], "cwe": 200})

# ---------------------------------------------------------------- LLM / AI application code
R("LLM-PROMPT-INJECTION", "Untrusted input interpolated into an LLM prompt", "medium", "llm",
  "Keep system instructions separate from user content, delimit/escape untrusted input, and apply input/output guardrails.",
  **{**_INJ, "llm": "LLM01", "cwe": [77, 1427]})
R("LLM-OUTPUT-EXECUTION", "LLM output executed or used in a query/command", "critical", "llm",
  "Treat model output as untrusted: validate against a strict schema, never pass it to eval/exec/shell/SQL.",
  **{**_INJ, "llm": "LLM05", "cwe": [94, 78], "attack": "T1059"})
R("LLM-EXCESSIVE-AGENCY", "Agent granted dangerous tools (shell/code exec)", "high", "llm",
  "Remove shell/REPL tools or sandbox them; require human approval for destructive actions; scope tool permissions.",
  **{"owasp2021": "A04", "owasp2025": "A06", "llm": "LLM06", "cwe": [250, 94], "attack": "T1059"})
R("LLM-TRUST-REMOTE-CODE", "Model loaded with trust_remote_code=True", "high", "llm",  # drimt:ignore LLM-TRUST-REMOTE-CODE
  "Avoid trust_remote_code or pin to a reviewed commit `revision=`; prefer safetensors weights.",
  **{"owasp2021": "A08", "owasp2025": "A03", "llm": "LLM03", "cwe": 829, "attack": "T1195.002"})
R("LLM-UNSAFE-MODEL-LOAD", "Model weights loaded via pickle (torch.load without weights_only)", "high", "llm",
  "Use `torch.load(..., weights_only=True)` or safetensors; verify model provenance and hashes.",
  **{"owasp2021": "A08", "owasp2025": "A08", "llm": ["LLM03", "LLM04"], "cwe": 502, "attack": "T1195.002"})
R("LLM-SECRET-IN-PROMPT", "Credential or sensitive data embedded in a system prompt", "high", "llm",
  "Never place secrets in prompts; enforce authorization outside the model.",
  **{"owasp2021": "A04", "owasp2025": "A06", "llm": ["LLM07", "LLM02"], "cwe": [200, 798]})
R("LLM-UNBOUNDED-CONSUMPTION", "LLM call without output/token bound", "low", "llm",
  "Set explicit max_tokens/timeouts and per-user rate limits and quotas.",
  **{"owasp2021": "A04", "owasp2025": "A06", "api": "API4", "llm": "LLM10", "cwe": 770, "attack": "T1499"})

# ---------------------------------------------------------------- external tools (mapping derived per finding)
R("EXTERNAL", "Finding reported by an external scanner", "medium", "external",
  "See the external tool's guidance linked in the finding.", **{})


def make_finding(rule_id: str, file: str, line: int = 1, message: str = "", snippet: str = "",
                 severity: str | None = None, extra: dict | None = None) -> Finding:
    rule = RULES[rule_id]
    fw = rule.frameworks
    if extra:
        for k, v in frameworks.expand(extra).items():
            fw[k] = list(dict.fromkeys(fw.get(k, []) + v))
    return Finding(
        rule_id=rule.id, title=rule.title, severity=severity or rule.severity, file=file, line=line,
        message=message or rule.title, snippet=snippet.strip()[:300], category=rule.category,
        frameworks=fw, remediation=rule.remediation, references=list(rule.references),
    )

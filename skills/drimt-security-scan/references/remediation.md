# Remediation patterns

Minimal, copyable secure defaults for the most common findings.

## Kubernetes workload (K8S-*)

```yaml
spec:
  automountServiceAccountToken: false
  securityContext:
    runAsNonRoot: true
    runAsUser: 10001
    seccompProfile: { type: RuntimeDefault }
  containers:
    - name: app
      image: registry.example.com/app:1.4.2@sha256:<digest>
      securityContext:
        allowPrivilegeEscalation: false
        readOnlyRootFilesystem: true
        capabilities: { drop: ["ALL"] }
      resources:
        requests: { cpu: 100m, memory: 128Mi }
        limits: { cpu: 500m, memory: 256Mi }
      env:
        - name: DB_PASSWORD
          valueFrom: { secretKeyRef: { name: db, key: password } }
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata: { name: default-deny }
spec: { podSelector: {}, policyTypes: [Ingress, Egress] }
```

Enforce cluster-wide with Pod Security Admission (`pod-security.kubernetes.io/enforce: restricted`) or Kyverno/Gatekeeper.

## Dockerfile (DOCKER-*)

```dockerfile
FROM python:3.12.7-slim@sha256:<digest>
RUN useradd --uid 10001 --create-home app
COPY --chown=app:app . /app
USER 10001
HEALTHCHECK CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://localhost:8080/health')"]
# Build-time secrets: RUN --mount=type=secret,id=npmrc npm ci
```

## Terraform / CloudFormation (CLOUD-*, AWS-*, AZURE-*, GCP-*)

```hcl
resource "aws_security_group_rule" "ssh" {
  type        = "ingress"
  from_port   = 22
  to_port     = 22
  protocol    = "tcp"
  cidr_blocks = ["10.0.0.0/8"]   # never 0.0.0.0/0; prefer SSM Session Manager
}
resource "aws_db_instance" "db" {
  publicly_accessible = false
  storage_encrypted   = true
}
resource "aws_instance" "web" {
  metadata_options {
    http_tokens = "required"
  }
}
resource "aws_s3_bucket_public_access_block" "b" {
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}
data "aws_iam_policy_document" "least" {
  statement {
    actions   = ["s3:GetObject"]
    resources = ["arn:aws:s3:::bucket/prefix/*"]
  }
}
```

Authenticate providers through OIDC/instance roles; never `access_key`/`secret_key` literals.

## GitHub Actions (GHA-*)

```yaml
permissions:
  contents: read
on: pull_request          # not pull_request_target for untrusted code
jobs:
  build:
    steps:
      - uses: actions/checkout@v4
      - uses: some-org/some-action@<40-char-sha> # v1.2.3
      - env:
          TITLE: ${{ github.event.pull_request.title }}
        run: echo "$TITLE"   # never ${{ }} inside run:
```

## Application code (CODE-*)

| Finding | Fix |
|---|---|
| SQL injection | `cur.execute("SELECT * FROM t WHERE id = ?", (uid,))`, ORM query builders |
| Command injection | `subprocess.run(["ping", "-c1", host], check=True)` with allowlist validation |
| Deserialization | `json.loads`, `yaml.safe_load`; never `pickle.loads` on untrusted data |
| Weak hash | `hashlib.sha256` for integrity, `argon2-cffi`/`bcrypt` for passwords |
| TLS verify off | Remove `verify=False`; set `REQUESTS_CA_BUNDLE` to your internal CA |
| JWT | `jwt.decode(tok, key, algorithms=["RS256"], audience=..., issuer=...)` |
| SSRF | Allowlist hosts, resolve and block private/link-local/metadata IPs, disable redirects |
| CORS | Explicit origin list; never `*` with credentials |

## LLM applications (LLM-*)

- Keep the system prompt static; pass user content only in `user` messages, delimited, and never include secrets in prompts.
- Treat model output as untrusted input: parse into a strict schema (`response_format`/JSON schema + validation) and never pass it to `eval`, shells or SQL.
- Give agents least-privilege tools; replace shell/REPL tools with narrow functions; require human approval for destructive actions; run code tools in a sandbox without credentials.
- Load models with `safetensors` or `torch.load(..., weights_only=True)`; avoid `trust_remote_code=True` or pin `revision=` to a reviewed commit.
- Bound cost: `max_tokens`, request timeouts, per-user rate limits and quotas.

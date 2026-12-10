from __future__ import annotations

import os
import re
import shutil
import subprocess

from ..catalog import make_finding
from ..yamlparse import dump, line_of, load_all
from .docker import SECRET_NAME
from .secrets import redact

WORKLOAD_KINDS = {"Pod", "Deployment", "StatefulSet", "DaemonSet", "ReplicaSet", "Job", "CronJob",
                  "ReplicationController", "DeploymentConfig"}
DANGEROUS_CAPS = {"ALL", "SYS_ADMIN", "NET_ADMIN", "SYS_PTRACE", "SYS_MODULE", "DAC_READ_SEARCH", "SYS_RAWIO", "BPF", "NET_RAW"}
SENSITIVE_HOSTPATHS = ("/var/run/docker.sock", "/run/containerd", "/var/run/crio", "/etc", "/root", "/proc", "/var/lib/kubelet", "/")


def _pod_spec(doc: dict):
    kind = doc.get("kind")
    spec = doc.get("spec") or {}
    if kind == "Pod":
        return spec
    if kind == "CronJob":
        spec = ((spec.get("jobTemplate") or {}).get("spec") or {})
    tmpl = spec.get("template") if isinstance(spec, dict) else None
    return (tmpl or {}).get("spec") if isinstance(tmpl, dict) else None


def _image_unpinned(image: str) -> bool:
    if not isinstance(image, str) or "@sha256:" in image or "{{" in image or "HELM_TEMPLATE" in image:
        return False
    last = image.rsplit("/", 1)[-1]
    return ":" not in last or last.endswith(":latest")


class K8sChecker:
    def __init__(self, rel: str, line_map=None):
        self.rel = rel
        self.line_map = line_map or (lambda n: n)
        self.out: list = []
        self.workloads: int = 0
        self.netpols: int = 0

    def add(self, rule, line, msg, snippet="", **kw):
        self.out.append(make_finding(rule, self.rel, self.line_map(line), msg, snippet, **kw))

    def check(self, doc: dict):
        if not isinstance(doc, dict):
            return
        kind = doc.get("kind")
        if kind == "List" and isinstance(doc.get("items"), list):
            for item in doc["items"]:
                self.check(item)
            return
        meta = doc.get("metadata") or {}
        name = f"{kind}/{meta.get('name', '?') if isinstance(meta, dict) else '?'}"
        if kind in WORKLOAD_KINDS:
            self.workloads += 1
            self.workload(doc, name, meta)
        elif kind in ("Role", "ClusterRole"):
            self.role(doc, name)
        elif kind in ("RoleBinding", "ClusterRoleBinding"):
            self.binding(doc, name)
        elif kind == "Service":
            spec = doc.get("spec") or {}
            if spec.get("type") == "LoadBalancer" and not spec.get("loadBalancerSourceRanges"):
                ann = " ".join(str(k) + str(v) for k, v in ((meta or {}).get("annotations") or {}).items())
                if not re.search(r"internal", ann, re.I):
                    self.add("K8S-PUBLIC-LOADBALANCER", line_of(spec, "type", line_of(doc)), f"{name} is an internet-facing LoadBalancer", "type: LoadBalancer")
        elif kind == "NetworkPolicy":
            self.netpols += 1

    def workload(self, doc, name, meta):
        pod = _pod_spec(doc)
        if not isinstance(pod, dict):
            return
        base = line_of(doc)
        if isinstance(meta, dict) and meta.get("namespace") in (None, "default") and "{{" not in str(meta.get("namespace", "")):
            if meta.get("namespace") == "default":
                self.add("K8S-DEFAULT-NAMESPACE", line_of(meta, "namespace", base), f"{name} is deployed to the default namespace", "namespace: default")
        for key in ("hostNetwork", "hostPID", "hostIPC"):
            if pod.get(key) is True:
                self.add("K8S-HOST-NAMESPACE", line_of(pod, key, base), f"{name} sets {key}: true", f"{key}: true")
        for idx, vol in enumerate(pod.get("volumes") or []):
            if isinstance(vol, dict) and isinstance(vol.get("hostPath"), dict):
                path = str(vol["hostPath"].get("path", ""))
                sev = "critical" if ("docker.sock" in path or "containerd" in path or "crio" in path or path == "/") else None
                self.add("K8S-HOSTPATH", line_of(pod.get("volumes"), idx, base), f"{name} mounts hostPath `{path}`", f"hostPath: {path}", severity=sev)
        if pod.get("automountServiceAccountToken") is not False:
            self.add("K8S-SA-TOKEN-AUTOMOUNT", line_of(pod, None, base), f"{name} auto-mounts its service account token", "automountServiceAccountToken: (unset)")
        psc = pod.get("securityContext") or {}
        pod_nonroot = psc.get("runAsNonRoot") is True or (isinstance(psc.get("runAsUser"), int) and psc.get("runAsUser") > 0)
        pod_seccomp = isinstance(psc.get("seccompProfile"), dict) and psc["seccompProfile"].get("type") in ("RuntimeDefault", "Localhost")
        if psc.get("runAsUser") == 0:
            self.add("K8S-RUN-AS-ROOT", line_of(psc, "runAsUser", base), f"{name} sets pod runAsUser: 0", "runAsUser: 0", severity="high")
        containers = []
        for key in ("initContainers", "containers", "ephemeralContainers"):
            lst = pod.get(key) or []
            for i, c in enumerate(lst):
                if isinstance(c, dict):
                    containers.append((c, line_of(lst, i, base)))
        for c, cln in containers:
            self.container(c, cln, name, pod_nonroot, pod_seccomp)

    def container(self, c, cln, wname, pod_nonroot, pod_seccomp):
        cname = f"{wname} container `{c.get('name', '?')}`"
        sc = c.get("securityContext") or {}
        if not isinstance(sc, dict):
            sc = {}
        if sc.get("privileged") is True:
            self.add("K8S-PRIVILEGED", line_of(sc, "privileged", cln), f"{cname} is privileged", "privileged: true")
        if sc.get("allowPrivilegeEscalation") is not False:
            self.add("K8S-PRIV-ESCALATION", line_of(sc, "allowPrivilegeEscalation", cln), f"{cname} does not set allowPrivilegeEscalation: false",
                     f"allowPrivilegeEscalation: {sc.get('allowPrivilegeEscalation', '(unset)')}")
        if sc.get("runAsUser") == 0:
            self.add("K8S-RUN-AS-ROOT", line_of(sc, "runAsUser", cln), f"{cname} runs as UID 0", "runAsUser: 0", severity="high")
        elif not (pod_nonroot or sc.get("runAsNonRoot") is True or (isinstance(sc.get("runAsUser"), int) and sc["runAsUser"] > 0)):
            self.add("K8S-RUN-AS-ROOT", cln, f"{cname} does not enforce runAsNonRoot", "runAsNonRoot: (unset)")
        caps = sc.get("capabilities") or {}
        added = {str(x).upper().replace("CAP_", "") for x in (caps.get("add") or [])} if isinstance(caps, dict) else set()
        bad = added & DANGEROUS_CAPS
        if bad:
            self.add("K8S-DANGEROUS-CAPS", line_of(caps, "add", cln), f"{cname} adds {', '.join(sorted(bad))}", f"capabilities.add: {sorted(bad)}")
        dropped = {str(x).upper() for x in (caps.get("drop") or [])} if isinstance(caps, dict) else set()
        if "ALL" not in dropped:
            self.add("K8S-CAPS-NOT-DROPPED", line_of(sc, "capabilities", cln), f"{cname} does not drop ALL capabilities", "capabilities.drop: (missing ALL)")
        if sc.get("readOnlyRootFilesystem") is not True:
            self.add("K8S-WRITABLE-ROOTFS", line_of(sc, "readOnlyRootFilesystem", cln), f"{cname} has a writable root filesystem", "readOnlyRootFilesystem: (not true)")
        if not pod_seccomp and not (isinstance(sc.get("seccompProfile"), dict) and sc["seccompProfile"].get("type") in ("RuntimeDefault", "Localhost")):
            self.add("K8S-NO-SECCOMP", cln, f"{cname} has no seccomp profile", "seccompProfile: (unset)")
        limits = ((c.get("resources") or {}).get("limits") or {}) if isinstance(c.get("resources"), dict) else {}
        if not isinstance(limits, dict) or "memory" not in limits or "cpu" not in limits:
            self.add("K8S-NO-RESOURCE-LIMITS", line_of(c, "resources", cln), f"{cname} is missing CPU/memory limits", "resources.limits: (incomplete)")
        image = c.get("image")
        if _image_unpinned(image):
            self.add("K8S-IMAGE-NOT-PINNED", line_of(c, "image", cln), f"{cname} image `{image}` is not pinned", f"image: {image}")
        env = c.get("env") or []
        for i, e in enumerate(env if isinstance(env, list) else []):
            if isinstance(e, dict) and "value" in e and SECRET_NAME.search(str(e.get("name", ""))):
                v = e.get("value")
                if isinstance(v, str) and len(v) >= 4 and "{{" not in v and "HELM_TEMPLATE" not in v:
                    self.add("K8S-SECRET-IN-ENV", line_of(env, i, cln), f"{cname} sets `{e.get('name')}` to a literal value",
                             f"{e.get('name')}={redact(v)}")

    def role(self, doc, name):
        for i, rule in enumerate(doc.get("rules") or []):
            if not isinstance(rule, dict):
                continue
            ln = line_of(doc.get("rules"), i, line_of(doc))
            verbs = [str(v) for v in rule.get("verbs") or []]
            res = [str(r) for r in rule.get("resources") or []]
            groups = [str(g) for g in rule.get("apiGroups") or []]
            if "*" in verbs or "*" in res or ("*" in groups and res):
                self.add("K8S-RBAC-WILDCARD", ln, f"{name} grants wildcard access (verbs={verbs}, resources={res})", f"verbs: {verbs} resources: {res}")
            elif "secrets" in res and set(verbs) & {"get", "list", "watch"} and not rule.get("resourceNames"):
                self.add("K8S-RBAC-SECRETS", ln, f"{name} can read all Secrets", f"resources: {res} verbs: {verbs}")

    def binding(self, doc, name):
        ref = doc.get("roleRef") or {}
        base = line_of(doc)
        if isinstance(ref, dict) and ref.get("name") == "cluster-admin":
            self.add("K8S-CLUSTER-ADMIN-BINDING", line_of(ref, "name", base), f"{name} binds cluster-admin", "roleRef.name: cluster-admin")
        for i, s in enumerate(doc.get("subjects") or []):
            if isinstance(s, dict) and s.get("name") in ("system:anonymous", "system:unauthenticated"):
                self.add("K8S-ANONYMOUS-BINDING", line_of(doc.get("subjects"), i, base), f"{name} grants access to {s.get('name')}", f"subject: {s.get('name')}")


def _is_k8s_doc(d) -> bool:
    return isinstance(d, dict) and "apiVersion" in d and "kind" in d and not str(d.get("apiVersion", "")).startswith("v1beta1/")


def _helm_charts(ctx) -> list:
    return sorted({os.path.dirname(f) for f in ctx.files if f.rsplit("/", 1)[-1] == "Chart.yaml"})


def _in_chart(rel: str, charts: list) -> bool:
    return any(rel.startswith((c + "/") if c else "") for c in charts) and "/templates/" in f"/{rel}"


# --------------------------------------------------------------- Helm rendering
def _values_lookup(values: dict, path: str):
    cur = values
    for part in path.strip(".").split("."):
        if not part:
            continue
        if isinstance(cur, dict) and part in cur:
            cur = cur[part]
        else:
            return None
    return cur


_ACTION = re.compile(r"\{\{-?\s*(.*?)\s*-?\}\}")


def _render_expr(expr: str, values: dict):
    expr = expr.strip()
    m = re.match(r"^(?:toYaml\s+)?(?:\.Values|\$\.Values)((?:\.[\w\-]+)*)\s*(?:\|\s*(.*))?$", expr)
    if m:
        val = _values_lookup(values, m.group(1))
        pipe = m.group(2) or ""
        dm = re.search(r"default\s+\"?([^\"|]+)\"?", pipe)
        if val is None and dm:
            val = dm.group(1).strip()
        return val
    m = re.match(r"^default\s+\"?([^\"\s]+)\"?\s+\.Values((?:\.[\w\-]+)*)", expr)
    if m:
        val = _values_lookup(values, m.group(2))
        return val if val is not None else m.group(1)
    return None


def render_chart_fallback(ctx, chart: str, rel: str):
    """Best-effort Helm template rendering without the helm binary.

    Returns (text, line_map) where line_map maps rendered line -> source line.
    """
    values = {}
    vtext = ctx.read(f"{chart}/values.yaml".lstrip("/"))
    if vtext:
        docs = load_all(vtext)
        values = docs[0] if docs and isinstance(docs[0], dict) else {}
    src = ctx.lines(rel)
    out, origin = [], []
    for n, line in enumerate(src, 1):
        stripped = line.strip()
        whole = re.fullmatch(r"\{\{-?\s*(.*?)\s*-?\}\}", stripped)
        if whole:
            expr = whole.group(1)
            m = re.match(r"^(?:toYaml|include\s+\"[^\"]+\")\s+(.*?)\s*\|\s*n?indent\s+(\d+)", expr)
            if m and expr.startswith("toYaml"):
                val = _render_expr(m.group(1), values)
                if isinstance(val, (dict, list)) and val:
                    for l in dump(val, int(m.group(2))).splitlines():
                        out.append(l)
                        origin.append(n)
            continue  # control structures (if/range/end/with/define) are dropped
        def sub(mm):
            v = _render_expr(mm.group(1), values)
            if v is None or isinstance(v, (dict, list)):
                return "HELM_TEMPLATE"
            if isinstance(v, bool):
                return "true" if v else "false"
            return str(v)
        new = _ACTION.sub(sub, line)
        # `key: {{ toYaml .Values.x | nindent N }}` style inline blocks
        out.append(new)
        origin.append(n)
    return "\n".join(out), (lambda ln: origin[ln - 1] if 0 < ln <= len(origin) else ln)


def _helm_template(ctx, chart: str):
    """Render with the real helm binary when installed. Returns {source_rel: text}."""
    if not shutil.which("helm"):
        return None
    try:
        proc = subprocess.run(["helm", "template", "drimt", ctx.abspath(chart)], capture_output=True, text=True, timeout=120)
    except Exception:
        return None
    if proc.returncode != 0:
        ctx.notes.append(f"helm template failed for {chart}: {proc.stderr.strip()[:200]}")
        return None
    files: dict = {}
    current = None
    for line in proc.stdout.splitlines():
        m = re.match(r"^# Source: [^/]+/(.*)$", line)
        if m:
            current = f"{chart}/{m.group(1)}".lstrip("/")
            files.setdefault(current, [])
            continue
        if current:
            files[current].append(line)
    return {k: "\n".join(v) for k, v in files.items()}


def scan(ctx) -> list:
    out = []
    charts = _helm_charts(ctx)
    workloads = netpols = 0
    for rel in ctx.files:
        if not rel.lower().endswith((".yaml", ".yml", ".json")) or _in_chart(rel, charts):
            continue
        if "/.github/" in f"/{rel}" or rel.rsplit("/", 1)[-1] in ("Chart.yaml", "values.yaml"):
            continue
        text = ctx.read(rel)
        if not text or "apiVersion" not in text or "kind" not in text:
            continue
        if rel.endswith(".json"):
            import json
            try:
                docs = [json.loads(text)]
            except Exception:
                continue
        else:
            docs = load_all(text)
        docs = [d for d in docs if _is_k8s_doc(d)]
        if not docs:
            continue
        chk = K8sChecker(rel)
        for d in docs:
            chk.check(d)
        out.extend(chk.out)
        workloads += chk.workloads
        netpols += chk.netpols

    for chart in charts:
        rendered = _helm_template(ctx, chart)
        for rel in ctx.files:
            if not (rel.startswith(f"{chart}/templates/".lstrip("/")) and rel.endswith((".yaml", ".yml"))):
                continue
            if rendered is not None:
                text, lmap = rendered.get(rel, ""), None
            else:
                text, lmap = render_chart_fallback(ctx, chart, rel)
            chk = K8sChecker(rel, lmap)
            for d in load_all(text):
                if _is_k8s_doc(d):
                    chk.check(d)
            out.extend(chk.out)
            workloads += chk.workloads
            netpols += chk.netpols
        if rendered is None:
            ctx.notes.append(f"helm not installed: chart `{chart or '.'}` rendered with built-in best-effort templating")

    if workloads and not netpols:
        first = next((f for f in out if f.category == "kubernetes"), None)
        out.append(make_finding("K8S-NO-NETWORK-POLICY", first.file if first else ".", 1,
                                f"{workloads} workload(s) found but no NetworkPolicy manifests in the scanned tree"))
    return out

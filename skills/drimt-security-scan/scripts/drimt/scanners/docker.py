from __future__ import annotations

import re

from ..catalog import make_finding
from ..yamlparse import line_of, load_all
from .secrets import redact

SECRET_NAME = re.compile(r"(?i)(password|passwd|secret|token|api[_-]?key|private[_-]?key|access[_-]?key|credential)")
PIPE_SHELL = re.compile(r"\b(curl|wget)\b[^|;&]*\|\s*(sudo\s+)?(ba|z|da)?sh\b")


def is_dockerfile(rel: str) -> bool:
    name = rel.rsplit("/", 1)[-1]
    return (name in ("Dockerfile", "Containerfile") or name.startswith("Dockerfile.")
            or name.endswith(".dockerfile") or name.endswith(".Dockerfile"))


def is_compose(rel: str) -> bool:
    name = rel.rsplit("/", 1)[-1].lower()
    return bool(re.fullmatch(r"(docker-)?compose(\.[\w\-]+)?\.ya?ml", name))


def _instructions(text: str):
    """Yield (line_no, INSTRUCTION, args) handling backslash continuations."""
    buf, start = "", 0
    for i, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not buf and (not line or line.startswith("#")):
            continue
        if not buf:
            start = i
        if line.endswith("\\"):
            buf += line[:-1] + " "
            continue
        buf += line
        parts = buf.split(None, 1)
        if parts:
            yield start, parts[0].upper(), parts[1] if len(parts) > 1 else ""
        buf = ""
    if buf.strip():
        parts = buf.split(None, 1)
        yield start, parts[0].upper(), parts[1] if len(parts) > 1 else ""


def _image_unpinned(image: str) -> bool:
    image = image.strip().strip('"\'')
    if not image or image.lower() == "scratch" or "$" in image or "@sha256:" in image:
        return False
    last = image.rsplit("/", 1)[-1]
    return ":" not in last or last.endswith(":latest")


def scan_dockerfile(ctx, rel: str) -> list:
    text = ctx.read(rel)
    if text is None:
        return []
    out = []
    stages, aliases = [], set()
    user_in_last, last_from_line, healthcheck = None, 1, False
    for ln, ins, args in _instructions(text):
        if ins == "FROM":
            tokens = [t for t in args.split() if not t.startswith("--")]
            image = tokens[0] if tokens else ""
            if len(tokens) >= 3 and tokens[1].lower() == "as":
                aliases.add(tokens[2].lower())
            stages.append(image)
            user_in_last, last_from_line = None, ln
            if image.lower() not in aliases and _image_unpinned(image):
                out.append(make_finding("DOCKER-LATEST-TAG", rel, ln, f"Base image `{image}` is not pinned", f"FROM {args}"))
        elif ins == "USER":
            user_in_last = args.strip().split(":")[0]
        elif ins == "ADD":
            srcs = [t for t in args.split() if not t.startswith("--")][:-1]
            if any(re.match(r"https?://", s) for s in srcs):
                out.append(make_finding("DOCKER-REMOTE-FETCH-EXEC", rel, ln, "ADD fetches a remote URL without integrity verification", f"ADD {args}", severity="medium"))
            elif not any(s.endswith((".tar", ".tar.gz", ".tgz", ".tar.xz", ".tar.bz2")) for s in srcs):
                out.append(make_finding("DOCKER-ADD-INSTEAD-OF-COPY", rel, ln, snippet=f"ADD {args}"))
        elif ins == "RUN":
            if PIPE_SHELL.search(args):
                out.append(make_finding("DOCKER-REMOTE-FETCH-EXEC", rel, ln, snippet=f"RUN {args}"))
            if re.search(r"chmod\s+(-R\s+)?0?777\b", args):
                out.append(make_finding("DOCKER-WORLD-WRITABLE", rel, ln, snippet=f"RUN {args}"))
        elif ins in ("ENV", "ARG"):
            pairs = re.findall(r"([A-Za-z_][A-Za-z0-9_]*)(?:\s*=\s*|\s+)(\"[^\"]*\"|'[^']*'|\S+)?", args)
            for name, value in pairs:
                value = (value or "").strip("\"'")
                if SECRET_NAME.search(name) and value and not value.startswith("$") and len(value) >= 4:
                    out.append(make_finding("DOCKER-SECRET-IN-ENV", rel, ln, f"`{ins} {name}` contains a literal secret",
                                            f"{ins} {name}={redact(value)}"))
        elif ins == "EXPOSE":
            if re.search(r"(^|\s)22(/tcp)?(\s|$)", args):
                out.append(make_finding("DOCKER-SSH-EXPOSED", rel, ln, snippet=f"EXPOSE {args}"))
        elif ins == "HEALTHCHECK":
            healthcheck = True
    if stages:
        if user_in_last is None or user_in_last in ("root", "0"):
            out.append(make_finding("DOCKER-ROOT-USER", rel, last_from_line,
                                    "Final stage has no non-root USER" if user_in_last is None else "Final stage explicitly runs as root",
                                    f"FROM {stages[-1]}"))
        if not healthcheck:
            out.append(make_finding("DOCKER-NO-HEALTHCHECK", rel, last_from_line, snippet=f"FROM {stages[-1]}"))
    return out


DANGEROUS_CAPS = {"ALL", "SYS_ADMIN", "NET_ADMIN", "SYS_PTRACE", "SYS_MODULE", "DAC_READ_SEARCH", "SYS_RAWIO", "BPF"}


def scan_compose(ctx, rel: str) -> list:
    out = []
    for doc in load_all(ctx.read(rel) or ""):
        services = doc.get("services") if isinstance(doc, dict) else None
        if not isinstance(services, dict):
            continue
        for name, svc in services.items():
            if not isinstance(svc, dict):
                continue
            ln = line_of(services, name)
            if svc.get("privileged") is True:
                out.append(make_finding("COMPOSE-PRIVILEGED", rel, line_of(svc, "privileged", ln), f"Service `{name}` runs privileged", "privileged: true"))
            for v in svc.get("volumes") or []:
                src = v.get("source", "") if isinstance(v, dict) else str(v).split(":")[0]
                if "docker.sock" in str(src):
                    out.append(make_finding("COMPOSE-DOCKER-SOCKET", rel, line_of(svc, "volumes", ln), f"Service `{name}` mounts the Docker socket", str(v)))
            for key in ("network_mode", "pid", "ipc"):
                if str(svc.get(key, "")).lower() == "host":
                    out.append(make_finding("COMPOSE-HOST-NAMESPACE", rel, line_of(svc, key, ln), f"Service `{name}` uses `{key}: host`", f"{key}: host"))
            caps = {str(c).upper().replace("CAP_", "") for c in (svc.get("cap_add") or [])}
            bad = caps & DANGEROUS_CAPS
            if bad:
                out.append(make_finding("COMPOSE-DANGEROUS-CAPS", rel, line_of(svc, "cap_add", ln), f"Service `{name}` adds {', '.join(sorted(bad))}", f"cap_add: {sorted(bad)}"))
            for opt in svc.get("security_opt") or []:
                if "unconfined" in str(opt):
                    out.append(make_finding("COMPOSE-SECCOMP-DISABLED", rel, line_of(svc, "security_opt", ln), f"Service `{name}` disables confinement", str(opt)))
            env = svc.get("environment")
            items = []
            if isinstance(env, dict):
                items = [(k, v, line_of(env, k, ln)) for k, v in env.items()]
            elif isinstance(env, list):
                for idx, e in enumerate(env):
                    if isinstance(e, str) and "=" in e:
                        k, v = e.split("=", 1)
                        items.append((k, v, line_of(env, idx, ln)))
            for k, v, eln in items:
                if v is None or isinstance(v, bool):
                    continue
                v = str(v)
                if SECRET_NAME.search(str(k)) and v and not v.startswith("$") and len(v) >= 4 and not k.upper().endswith("_FILE"):
                    out.append(make_finding("COMPOSE-SECRET-IN-ENV", rel, eln, f"Service `{name}` sets `{k}` to a literal value", f"{k}={redact(v)}"))
            image = svc.get("image")
            if isinstance(image, str) and _image_unpinned(image):
                out.append(make_finding("COMPOSE-LATEST-TAG", rel, line_of(svc, "image", ln), f"Service `{name}` image `{image}` is not pinned", f"image: {image}"))
    return out


def scan(ctx) -> list:
    out = []
    for rel in ctx.files:
        if is_dockerfile(rel):
            out.extend(scan_dockerfile(ctx, rel))
        elif is_compose(rel):
            out.extend(scan_compose(ctx, rel))
    return out

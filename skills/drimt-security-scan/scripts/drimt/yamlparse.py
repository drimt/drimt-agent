"""YAML loading with line numbers.

Uses PyYAML when installed; otherwise falls back to a small parser for the
block-style subset used by Kubernetes, Compose, GitHub Actions and
CloudFormation. Mappings are returned as :class:`LDict` (``.lines[key]`` gives
the 1-based line of each key) and sequences as :class:`LList`
(``.lines[i]``). CloudFormation short tags (``!Ref x``) become ``{"Ref": x}`` /
``{"Fn::Sub": ...}``.
"""
from __future__ import annotations

import os
import re


class LDict(dict):
    def __init__(self, *a, **kw):
        super().__init__(*a, **kw)
        self.lines: dict = {}
        self.line: int = 1


class LList(list):
    def __init__(self, *a, **kw):
        super().__init__(*a, **kw)
        self.lines: list = []
        self.line: int = 1


def line_of(node, key=None, default: int = 1) -> int:
    if key is not None and isinstance(node, (LDict, LList)):
        try:
            return node.lines[key] if isinstance(node, LDict) else node.lines[key]
        except (KeyError, IndexError, TypeError):
            pass
    return getattr(node, "line", default) or default


def _tag_wrap(tag: str, value):
    tag = tag.lstrip("!")
    if tag in ("Ref", "Condition"):
        return {tag: value}
    if tag.startswith("!") or tag in ("", "str", "int", "bool", "float", "binary"):
        return value
    return {f"Fn::{tag}": value}


# ------------------------------------------------------------------ PyYAML path
def _pyyaml_loader():
    if os.environ.get("DRIMT_PURE_YAML"):
        return None
    try:
        import yaml  # type: ignore
    except Exception:
        return None

    class Loader(yaml.SafeLoader):
        pass

    # YAML 1.1 turns `on:` (GitHub Actions) into True; keep it a string.
    Loader.yaml_implicit_resolvers = {
        k: [(tag, rx) for tag, rx in v if tag != "tag:yaml.org,2002:bool"]
        for k, v in yaml.SafeLoader.yaml_implicit_resolvers.items()
    }
    Loader.add_implicit_resolver(
        "tag:yaml.org,2002:bool", re.compile(r"^(?:true|True|TRUE|false|False|FALSE)$"), list("tTfF"))

    def construct_mapping(loader, node, deep=False):
        loader.flatten_mapping(node)
        d = LDict()
        d.line = node.start_mark.line + 1
        for k_node, v_node in node.value:
            k = loader.construct_object(k_node, deep=True)
            try:
                hash(k)
            except TypeError:
                k = str(k)
            d[k] = loader.construct_object(v_node, deep=True)
            d.lines[k] = k_node.start_mark.line + 1
        return d

    def construct_seq(loader, node, deep=False):
        lst = LList()
        lst.line = node.start_mark.line + 1
        for child in node.value:
            lst.append(loader.construct_object(child, deep=True))
            lst.lines.append(child.start_mark.line + 1)
        return lst

    def construct_tag(loader, suffix, node):
        if isinstance(node, yaml.ScalarNode):
            val = loader.construct_scalar(node)
        elif isinstance(node, yaml.SequenceNode):
            val = construct_seq(loader, node)
        else:
            val = construct_mapping(loader, node)
        return _tag_wrap(suffix, val)

    Loader.add_constructor(yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, construct_mapping)
    Loader.add_constructor(yaml.resolver.BaseResolver.DEFAULT_SEQUENCE_TAG, construct_seq)
    Loader.add_multi_constructor("!", construct_tag)
    return yaml, Loader


def load_all(text: str) -> list:
    """Parse every document in ``text``. Returns [] for unparseable input."""
    loader = _pyyaml_loader()
    if loader:
        yaml, Loader = loader
        try:
            return [d for d in yaml.load_all(text, Loader=Loader) if d is not None]
        except Exception:
            pass
    try:
        return MiniYaml(text).documents()
    except Exception:
        return []


# ------------------------------------------------------------------ fallback parser
_KEY_RE = re.compile(r"""^(?:"((?:[^"\\]|\\.)*)"|'((?:[^']|'')*)'|([^\s#'"\[\]{},&*!|>?-][^#]*?|[?-][^\s#][^#]*?|<<))\s*:(?:\s+|$)(.*)$""")


def _strip_comment(s: str) -> str:
    out, q = [], None
    for i, ch in enumerate(s):
        if q:
            if ch == q:
                q = None
        elif ch in "\"'" and (i == 0 or s[i - 1] in " \t:[{,-"):
            q = ch
        elif ch == "#" and (i == 0 or s[i - 1] in " \t"):
            break
        out.append(ch)
    return "".join(out).rstrip()


def _scalar(s: str):
    s = s.strip()
    if s == "" or s in ("~", "null", "Null", "NULL"):
        return None
    if s[0] == '"' and s.endswith('"') and len(s) >= 2:
        body = s[1:-1]
        return re.sub(r'\\(["\\/nt])', lambda m: {"n": "\n", "t": "\t"}.get(m.group(1), m.group(1)), body)
    if s[0] == "'" and s.endswith("'") and len(s) >= 2:
        return s[1:-1].replace("''", "'")
    if s in ("true", "True", "TRUE"):
        return True
    if s in ("false", "False", "FALSE"):
        return False
    if re.fullmatch(r"[-+]?\d+", s):
        try:
            return int(s)
        except ValueError:
            return s
    if re.fullmatch(r"[-+]?(\d+\.\d*|\.\d+)([eE][-+]?\d+)?", s):
        return float(s)
    return s


class _Flow:
    """Parser for flow collections: [a, b] and {k: v}."""

    def __init__(self, s: str, line: int):
        self.s, self.i, self.line = s, 0, line

    def parse(self):
        v = self.value()
        return v

    def ws(self):
        while self.i < len(self.s) and self.s[self.i] in " \t\n\r":
            self.i += 1

    def value(self):
        self.ws()
        if self.i >= len(self.s):
            return None
        c = self.s[self.i]
        if c == "[":
            self.i += 1
            out = LList()
            out.line = self.line
            while True:
                self.ws()
                if self.i >= len(self.s):
                    return out
                if self.s[self.i] == "]":
                    self.i += 1
                    return out
                start = self.i
                out.append(self.value())
                out.lines.append(self.line)
                self.ws()
                if self.i < len(self.s) and self.s[self.i] == ",":
                    self.i += 1
                elif self.i == start:
                    self.i += 1  # unexpected token (e.g. stray '}'): skip it
        if c == "{":
            self.i += 1
            out = LDict()
            out.line = self.line
            while True:
                self.ws()
                if self.i >= len(self.s):
                    return out
                if self.s[self.i] == "}":
                    self.i += 1
                    return out
                k = self.atom(stop=":,}")
                self.ws()
                v = None
                if self.i < len(self.s) and self.s[self.i] == ":":
                    self.i += 1
                    v = self.value()
                out[k] = v
                out.lines[k] = self.line
                self.ws()
                if self.i < len(self.s) and self.s[self.i] == ",":
                    self.i += 1
        return self.atom(stop=",]}")

    def atom(self, stop: str):
        self.ws()
        if self.i < len(self.s) and self.s[self.i] in "\"'":
            q = self.s[self.i]
            j = self.i + 1
            while j < len(self.s):
                if self.s[j] == "\\" and q == '"':
                    j += 2
                    continue
                if self.s[j] == q:
                    if q == "'" and j + 1 < len(self.s) and self.s[j + 1] == "'":
                        j += 2
                        continue
                    break
                j += 1
            tok = self.s[self.i:j + 1]
            self.i = j + 1
            return _scalar(tok)
        j = self.i
        while j < len(self.s) and self.s[j] not in stop:
            if self.s[j] == ":" and ":" in stop and (j + 1 >= len(self.s) or self.s[j + 1] not in " \t"):
                j += 1
                continue
            j += 1
        tok = self.s[self.i:j]
        self.i = j
        tag = re.match(r"^!(\S+)\s+(.*)$", tok.strip())
        if tag:
            return _tag_wrap(tag.group(1), _scalar(tag.group(2)))
        return _scalar(tok)


class MiniYaml:
    def __init__(self, text: str):
        self.raw = text.replace("\t", "  ").splitlines()
        self.anchors: dict = {}

    # -- document splitting
    def documents(self) -> list:
        docs, start = [], 0
        bounds = []
        for i, line in enumerate(self.raw):
            if re.match(r"^(---|\.\.\.)(\s|$)", line):
                bounds.append((start, i))
                start = i + 1
                rest = line[3:].strip()
                if rest and not rest.startswith("#") and line.startswith("---"):
                    # `--- value` inline document start: treat rest as first line
                    self.raw[i] = " " * 4 + rest
                    start = i
        bounds.append((start, len(self.raw)))
        for a, b in bounds:
            self.end = b
            i = self._next(a)
            if i is None:
                continue
            val, _ = self._block(i, self._indent(i))
            if val is not None:
                docs.append(val)
        return docs

    # -- line helpers
    def _content(self, i: int) -> str:
        return _strip_comment(self.raw[i]).strip()

    def _indent(self, i: int) -> int:
        line = self.raw[i]
        return len(line) - len(line.lstrip(" "))

    def _next(self, i: int):
        while i < self.end:
            c = self._content(i)
            if c and not c.startswith("%"):
                return i
            i += 1
        return None

    @staticmethod
    def _is_item(c: str) -> bool:
        return c == "-" or c.startswith("- ")

    # -- structure
    def _block(self, i: int, indent: int):
        c = self._content(i)
        if self._is_item(c):
            return self._seq(i, indent)
        if _KEY_RE.match(c):
            return self._map(i, indent, c)
        val, j = self._value(c, i, indent)
        return val, j

    def _map(self, i: int, indent: int, first: str | None = None):
        d = LDict()
        d.line = i + 1
        content = first
        while i is not None and i < self.end:
            if content is None:
                if self._indent(i) != indent:
                    break
                content = self._content(i)
            m = _KEY_RE.match(content)
            if not m or self._is_item(content):
                break
            key = m.group(1) if m.group(1) is not None else (
                m.group(2).replace("''", "'") if m.group(2) is not None else m.group(3).strip())
            rest = m.group(4).strip()
            key_line = i + 1
            val, i = self._after_key(rest, i, indent)
            if key == "<<" and isinstance(val, dict):
                for k, v in val.items():
                    d.setdefault(k, v)
                    d.lines.setdefault(k, key_line)
            else:
                d[key] = val
                d.lines[key] = key_line
            content = None
            if i is None:
                break
        return d, i

    def _seq(self, i: int, indent: int):
        lst = LList()
        lst.line = i + 1
        while i is not None and i < self.end and self._indent(i) == indent:
            c = self._content(i)
            if not self._is_item(c):
                break
            rest = c[1:].lstrip()
            item_line = i + 1
            if not rest:
                j = self._next(i + 1)
                if j is not None and self._indent(j) > indent:
                    val, i = self._block(j, self._indent(j))
                else:
                    val, i = None, j
            else:
                inner_indent = indent + (len(c) - len(rest))
                if _KEY_RE.match(rest) and not rest.startswith(("[", "{")):
                    val, i = self._map(i, inner_indent, rest)
                elif self._is_item(rest):
                    self.raw[i] = " " * inner_indent + rest
                    val, i = self._seq(i, inner_indent)
                else:
                    val, i = self._value(rest, i, indent)
            lst.append(val)
            lst.lines.append(item_line)
        return lst, i

    def _after_key(self, rest: str, i: int, indent: int):
        anchor = None
        m = re.match(r"^&(\S+)\s*(.*)$", rest)
        if m:
            anchor, rest = m.group(1), m.group(2)
        tag = None
        m = re.match(r"^!(\S*)\s*(.*)$", rest)
        if m:
            tag, rest = m.group(1), m.group(2)
        if rest == "":
            j = self._next(i + 1)
            if j is not None and (self._indent(j) > indent or (
                    self._indent(j) == indent and self._is_item(self._content(j)))):
                val, nxt = self._block(j, self._indent(j))
            else:
                val, nxt = None, j
        else:
            val, nxt = self._value(rest, i, indent)
        if tag is not None:
            val = _tag_wrap(tag, val)
        if anchor:
            self.anchors[anchor] = val
        return val, nxt

    def _value(self, rest: str, i: int, indent: int):
        if rest.startswith("*"):
            return self.anchors.get(rest[1:].strip()), self._next(i + 1)
        m = re.match(r"^!(\S+)\s*(.*)$", rest)
        if m:
            val, nxt = self._value(m.group(2), i, indent) if m.group(2) else (None, self._next(i + 1))
            return _tag_wrap(m.group(1), val), nxt
        if re.match(r"^[|>][-+0-9]*$", rest):
            return self._block_scalar(rest[0] == ">", i, indent)
        if rest[0] in "[{":
            buf, j = rest, i
            while not self._balanced(buf) and j + 1 < self.end:
                j += 1
                buf += " " + self._content(j)
            return _Flow(buf, i + 1).parse(), self._next(j + 1)
        if rest[0] in "\"'" and not (len(rest) > 1 and rest.endswith(rest[0])):
            buf, j = rest, i
            while j + 1 < self.end and not (len(buf) > 1 and buf.rstrip().endswith(rest[0])):
                j += 1
                buf += " " + self.raw[j].strip()
            return _scalar(buf), self._next(j + 1)
        # plain scalar possibly continued on deeper-indented lines
        parts, j = [rest], i
        while True:
            k = self._next(j + 1)
            if k is None or self._indent(k) <= indent:
                break
            c = self._content(k)
            if _KEY_RE.match(c) or self._is_item(c):
                break
            parts.append(c)
            j = k
        return _scalar(" ".join(parts)), self._next(j + 1)

    def _block_scalar(self, folded: bool, i: int, indent: int):
        lines, j = [], i + 1
        block_indent = None
        while j < self.end:
            line = self.raw[j]
            if line.strip() == "":
                lines.append("")
                j += 1
                continue
            ind = len(line) - len(line.lstrip(" "))
            if ind <= indent:
                break
            if block_indent is None:
                block_indent = ind
            lines.append(line[block_indent:] if ind >= block_indent else line.strip())
            j += 1
        while lines and lines[-1] == "":
            lines.pop()
        text = (" ".join(lines) if folded else "\n".join(lines)) + "\n"
        return text, self._next(j)

    @staticmethod
    def _balanced(s: str) -> bool:
        depth, q = 0, None
        for ch in s:
            if q:
                if ch == q:
                    q = None
            elif ch in "\"'":
                q = ch
            elif ch in "[{":
                depth += 1
            elif ch in "]}":
                depth -= 1
        return depth <= 0


def dump(value, indent: int = 0) -> str:
    """Minimal YAML emitter used to inline Helm `toYaml` values."""
    pad = " " * indent
    if isinstance(value, dict):
        if not value:
            return pad + "{}"
        out = []
        for k, v in value.items():
            if isinstance(v, (dict, list)) and v:
                out.append(f"{pad}{k}:")
                out.append(dump(v, indent + 2))
            else:
                out.append(f"{pad}{k}: {_dump_scalar(v)}")
        return "\n".join(out)
    if isinstance(value, list):
        if not value:
            return pad + "[]"
        out = []
        for v in value:
            if isinstance(v, (dict, list)) and v:
                inner = dump(v, indent + 2).lstrip(" ")
                out.append(f"{pad}- {inner}")
            else:
                out.append(f"{pad}- {_dump_scalar(v)}")
        return "\n".join(out)
    return pad + _dump_scalar(value)


def _dump_scalar(v) -> str:
    if v is None:
        return "null"
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, (int, float)):
        return str(v)
    if isinstance(v, (dict, list)):
        return "{}" if isinstance(v, dict) else "[]"
    s = str(v)
    if s == "" or re.search(r"[:#\[\]{},&*!|>'\"%@`]", s) or s in ("true", "false", "null"):
        return '"' + s.replace("\\", "\\\\").replace('"', '\\"') + '"'
    return s

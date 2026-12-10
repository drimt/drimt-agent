"""Lightweight HCL (Terraform) parser.

Produces a tree of :class:`Block` objects. Attribute values are converted to
Python literals when they are simple (strings, numbers, bools, lists, objects);
anything else (references, function calls) is kept as the raw expression
string, which is enough for static policy checks.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field


@dataclass
class Attr:
    value: object
    raw: str
    line: int


@dataclass
class Block:
    type: str
    labels: list
    line: int
    attrs: dict = field(default_factory=dict)
    blocks: list = field(default_factory=list)
    end_line: int = 0

    def get(self, name, default=None):
        a = self.attrs.get(name)
        return a.value if a else default

    def raw(self, name, default=""):
        a = self.attrs.get(name)
        return a.raw if a else default

    def line_of(self, name):
        a = self.attrs.get(name)
        return a.line if a else self.line

    def children(self, type_):
        return [b for b in self.blocks if b.type == type_]

    def child(self, type_):
        c = self.children(type_)
        return c[0] if c else None

    def walk(self):
        yield self
        for b in self.blocks:
            yield from b.walk()


_IDENT = re.compile(r"[A-Za-z_][A-Za-z0-9_\-\.]*")


class _Parser:
    def __init__(self, text: str):
        self.s = text
        self.i = 0
        self.n = len(text)

    @property
    def line(self) -> int:
        return self.s.count("\n", 0, self.i) + 1

    def skip(self, newlines=True):
        while self.i < self.n:
            c = self.s[self.i]
            if c in " \t\r" or (newlines and c == "\n"):
                self.i += 1
            elif c == "#" or self.s.startswith("//", self.i):
                j = self.s.find("\n", self.i)
                self.i = self.n if j < 0 else j
            elif self.s.startswith("/*", self.i):
                j = self.s.find("*/", self.i + 2)
                self.i = self.n if j < 0 else j + 2
            else:
                break

    def body(self, root: Block):
        while True:
            self.skip()
            if self.i >= self.n:
                return
            if self.s[self.i] == "}":
                self.i += 1
                root.end_line = self.line
                return
            start_line = self.line
            name = self.ident_or_string()
            if name is None:
                # Unknown token: skip to end of line to stay resilient.
                j = self.s.find("\n", self.i)
                self.i = self.n if j < 0 else j + 1
                continue
            self.skip(newlines=False)
            if self.i < self.n and self.s[self.i] == "=" and not self.s.startswith("==", self.i):
                self.i += 1
                self.skip(newlines=False)
                raw = self.expression()
                root.attrs[name] = Attr(_literal(raw), raw.strip(), start_line)
                continue
            labels = []
            while self.i < self.n and self.s[self.i] != "{":
                self.skip(newlines=False)
                lab = self.ident_or_string()
                if lab is None:
                    break
                labels.append(lab)
                self.skip(newlines=False)
            if self.i < self.n and self.s[self.i] == "{":
                self.i += 1
                blk = Block(name, labels, start_line)
                self.body(blk)
                root.blocks.append(blk)
            else:
                j = self.s.find("\n", self.i)
                self.i = self.n if j < 0 else j + 1

    def ident_or_string(self):
        if self.i >= self.n:
            return None
        if self.s[self.i] == '"':
            j = self.i + 1
            while j < self.n and self.s[j] != '"':
                j += 2 if self.s[j] == "\\" else 1
            val = self.s[self.i + 1:j]
            self.i = j + 1
            return val
        m = _IDENT.match(self.s, self.i)
        if not m:
            return None
        self.i = m.end()
        return m.group(0)

    def expression(self) -> str:
        start, depth = self.i, 0
        while self.i < self.n:
            c = self.s[self.i]
            if c == '"':
                self.string()
                continue
            if self.s.startswith("<<", self.i):
                m = re.match(r"<<-?\s*([A-Za-z_][A-Za-z0-9_]*)[ \t]*\n", self.s[self.i:])
                if m:
                    tag = m.group(1)
                    self.i += m.end()
                    end = re.compile(r"^[ \t]*" + re.escape(tag) + r"[ \t]*$", re.M).search(self.s, self.i)
                    self.i = end.end() if end else self.n
                    continue
            if c in "([{":
                depth += 1
            elif c in ")]}":
                if depth == 0:
                    break
                depth -= 1
            elif c == "\n" and depth == 0:
                break
            elif depth == 0 and (c == "#" or self.s.startswith("//", self.i)):
                break
            elif depth > 0 and (c == "#" or self.s.startswith("//", self.i)):
                j = self.s.find("\n", self.i)
                self.i = self.n if j < 0 else j
                continue
            self.i += 1
        raw = self.s[start:self.i]
        if self.i < self.n and self.s[self.i] in "#/":
            j = self.s.find("\n", self.i)
            self.i = self.n if j < 0 else j
        return raw

    def string(self):
        self.i += 1
        interp = 0
        while self.i < self.n:
            c = self.s[self.i]
            if c == "\\":
                self.i += 2
                continue
            if self.s.startswith("${", self.i):
                interp += 1
                self.i += 2
                continue
            if c == "}" and interp:
                interp -= 1
            elif c == '"' and not interp:
                self.i += 1
                return
            self.i += 1


def _split_top(s: str, sep: str = ",") -> list:
    parts, depth, cur, q = [], 0, [], False
    i = 0
    while i < len(s):
        c = s[i]
        if c == '"' and (i == 0 or s[i - 1] != "\\"):
            q = not q
        elif not q:
            if c in "([{":
                depth += 1
            elif c in ")]}":
                depth -= 1
            elif depth == 0 and (c == sep or (sep == "," and c == "\n")):
                parts.append("".join(cur))
                cur = []
                i += 1
                continue
        cur.append(c)
        i += 1
    parts.append("".join(cur))
    return [p.strip() for p in parts if p.strip()]


def _literal(raw: str):
    s = raw.strip()
    if not s:
        return None
    if s.startswith('"') and s.endswith('"') and s.count('"') == 2 or (
            s.startswith('"') and s.endswith('"') and '\\"' in s):
        return s[1:-1].replace('\\"', '"').replace("\\\\", "\\")
    m = re.match(r"<<-?\s*([A-Za-z_]\w*)[ \t]*\n(.*)\n[ \t]*\1[ \t]*$", s, re.S)
    if m:
        return m.group(2)
    if s in ("true", "false"):
        return s == "true"
    if s == "null":
        return None
    if re.fullmatch(r"-?\d+", s):
        return int(s)
    if re.fullmatch(r"-?\d+\.\d+", s):
        return float(s)
    if s.startswith("[") and s.endswith("]"):
        return [_literal(p) for p in _split_top(s[1:-1])]
    if s.startswith("{") and s.endswith("}"):
        out = {}
        for p in _split_top(s[1:-1]):
            m = re.match(r'^"?([^"=:]+?)"?\s*[=:]\s*(.*)$', p, re.S)
            if m:
                out[m.group(1).strip()] = _literal(m.group(2))
        return out
    return s


def parse(text: str) -> Block:
    root = Block("__root__", [], 1)
    _Parser(text).body(root)
    return root

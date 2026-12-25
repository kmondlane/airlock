"""Key and token formats of many services, from Gitleaks (https://github.com/gitleaks/gitleaks, MIT).

The patterns are data: data/gitleaks_rules.json, made by tools/update_key_patterns.py, names the version.
They are written for Go, so they are turned into Python's syntax here, each the first time it is needed.
"""
from __future__ import annotations

import json
import re
from functools import cached_property
from pathlib import Path
from typing import Iterator

_DATA = json.loads((Path(__file__).parent / "data" / "gitleaks_rules.json").read_text(encoding="utf-8"))

# up to 50 characters before the service's name: they aren't part of the key, and make the search slow
_LEAD = r"[\w.-]{0,50}?"
# Gitleaks reads files, where a key ends at a quote or a space. In a chat it can also stand before a comma or a bracket.
_END = r"""(?:[\x60'"\s;]|\\[nr]|$)"""
_END_HERE = r"(?![\w\-/+=])"
_FLAGS = re.compile(r"\(\?(-?[is]+)\)")


def _class(go: str, i: int) -> int:
    """Where the character class that starts at i ends."""
    j = i + 1
    j += go.startswith("^", j)
    j += go.startswith("]", j)
    while go[j] != "]":
        if go.startswith("[:", j):
            j = go.index(":]", j) + 2
        else:
            j += 2 if go[j] == "\\" else 1
    return j + 1


def to_python(go: str) -> str:
    """The same pattern in Python's syntax, for use with re.ASCII (in Go \\w, \\d and \\s are ASCII)."""
    out: list[str] = []
    groups: list[list[str]] = [[]]  # flags switched on inside each open group, for the rest of it
    i = 0
    while i < len(go):
        if go.startswith(_LEAD, i):
            i += len(_LEAD)
            continue
        if go.startswith(_END, i):
            out.append(_END_HERE)
            i += len(_END)
            continue
        c, m = go[i], _FLAGS.match(go, i)
        if m:  # (?i) in the middle: Python only knows (?i:...)
            groups[-1].append(m.group(1))
            out.append(f"(?{m.group(1)}:")
            i = m.end()
            continue
        if c == "\\":
            out.append(r"\Z" if go[i + 1] == "z" else go[i:i + 2])
            i += 2
            continue
        if c == "[":
            j = _class(go, i)
            inside = go[i + 1:j - 1].replace("[:alnum:]", "0-9A-Za-z")
            out.append("[" + re.sub(r"(?<!\\)\[|([&~|])(?=\1)", r"\\\g<0>", inside) + "]")
            i = j
            continue
        if c == "(":
            groups.append([])
        elif c in "|)":
            out.append(")" * len(groups[-1]))
            if c == ")":
                groups.pop()
            else:
                c += "".join(f"(?{f}:" for f in groups[-1])
        out.append(r"\Z" if c == "$" else c)
        i += 1
    return "".join(out) + ")" * len(groups[0])


class Rule:
    def __init__(self, data: dict):
        self.id: str = data["id"]
        self.type = "TOKEN" if "token" in self.id else "KEY"
        self.keywords: list[str] = data["keywords"]  # one of them is in every text that holds such a key
        self.entropy: float = max(data.get("entropy", 0), 2)  # 0000-0000 stands for a key, but isn't one
        self._data = data

    @cached_property
    def pattern(self) -> re.Pattern:
        return re.compile(to_python(self._data["regex"]), re.ASCII)

    @cached_property
    def _allow(self) -> list[re.Pattern]:
        return [re.compile(to_python(p), re.ASCII) for p in self._data.get("allow", [])]

    def _key(self, m: re.Match) -> int:
        """Which group of the pattern is the key: the first one that matched, or all of it if there is none."""
        if self.id == "microsoft-teams-webhook":  # its groups are only there to repeat something
            return 0
        return self._data.get("secretGroup") or next((i for i, g in enumerate(m.groups(), 1) if g), 0)

    def find(self, text: str) -> Iterator[tuple[int, int]]:
        for m in self.pattern.finditer(text):
            start, end = m.span(self._key(m))
            if not any(a.search(text[start:end]) for a in self._allow):
                yield start, end


RULES = [Rule(r) for r in _DATA["rules"]]

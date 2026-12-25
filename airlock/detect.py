"""Detectors: deterministic rules first, then an optional local model.

Everything here runs on the user's machine. Nothing in this module talks to a
remote service; the only network call is to the local model URL from config,
and config refuses a non-loopback local model unless told otherwise.
"""
from __future__ import annotations

import bisect
import hashlib
import json
import time
import os
import math
import re
import socket
import threading
import urllib.error
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlparse

from . import keys
from .narrow import narrow, ordinary

# Types whose real value must never be put back into a tool call the remote
# model asked for (a prompt-injected model could otherwise exfiltrate them).
SECRET_TYPES = {"SECRET", "KEY", "PASSWORD", "TOKEN", "CARD", "SSN"}


@dataclass
class Span:
    start: int
    end: int
    type: str
    value: str
    source: str  # rule name, "env", "deny:<identity>", "llm", "vault"
    owner: str | None = None  # identity that owns this value, if known
    parts: tuple["Span", ...] = ()  # finds inside a widened span that count by themselves too

    @property
    def length(self) -> int:
        return self.end - self.start


# ---------------------------------------------------------------- rules
# Every rule runs over the whole conversation on each request, so a pattern must not start
# with an open-ended run like [\w.]*: on long dotted text that takes minutes.
_RULES: list[tuple[str, str, re.Pattern, int]] = []


def _rule(name: str, typ: str, pattern: str, group: int = 0, flags: int = 0) -> None:
    _RULES.append((name, typ, re.compile(pattern, flags), group))


# a private key, also one cut off before its END line (head, a Read limit), with or without
# the Read tool's line numbers, quotes around each line, or "\\n" written out
_PEM_SEP = r"(?:(?:\\r|\\n|\r?\n)(?:[ \t>|]*\d+(?:\t|→))?[ \t\"'+]*)"
_PEM_BODY = r"[A-Za-z0-9+/=]{16,}"
_PEM_END = r"-----END [A-Z ]*PRIVATE KEY-----"
_PEM_TAIL = re.compile(rf"(?:^[ \t]*(?:\d+(?:\t|→))?|\\n|[\"'])(?:{_PEM_BODY}{_PEM_SEP}+)+(?:[A-Za-z0-9+/=]+{_PEM_SEP}+)?\Z", re.M)

_rule("anthropic-key", "KEY", r"sk-ant-[A-Za-z0-9_\-]{20,}")
_rule("openai-key", "KEY", r"\bsk-(?:proj-|svcacct-)?[A-Za-z0-9_\-]{20,}")
_rule("stripe-key", "KEY", r"\b(?:sk|rk|pk)_(?:live|test)_[A-Za-z0-9]{16,}")
_rule("aws-access-key", "KEY", r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")
_rule("github-token", "TOKEN", r"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{40,})")
_rule("gitlab-token", "TOKEN", r"\bgl(?:pat|dt|rt|cbt|ptt|soat|ft)-[A-Za-z0-9_\-]{20,}")
_rule("npm-token", "TOKEN", r"\bnpm_[A-Za-z0-9]{36,}")
_rule("pypi-token", "TOKEN", r"\bpypi-[A-Za-z0-9_\-]{40,}")
_rule("huggingface-token", "TOKEN", r"\bhf_[A-Za-z0-9]{30,}")
_rule("webhook-secret", "SECRET", r"\bwhsec_[A-Za-z0-9+/=]{16,}")
_rule("sendgrid-key", "KEY", r"\bSG\.[A-Za-z0-9_\-]{16,}\.[A-Za-z0-9_\-]{16,}")
_rule("groq-key", "KEY", r"\bgsk_[A-Za-z0-9]{40,}")
_rule("xai-key", "KEY", r"\bxai-[A-Za-z0-9]{40,}")
_rule("google-oauth", "TOKEN", r"\b(?:GOCSPX-|ya29\.)[A-Za-z0-9_\-]{20,}")
_rule("digitalocean-token", "TOKEN", r"\bdo[opr]_v1_[0-9a-f]{64}")
_rule("shopify-token", "TOKEN", r"\bshp(?:at|ca|pa|ss)_[0-9a-fA-F]{32}")
_rule("linear-key", "KEY", r"\blin_(?:api|oauth)_[A-Za-z0-9]{32,}")
_rule("notion-token", "TOKEN", r"\bntn_[A-Za-z0-9]{40,}")
_rule("databricks-token", "TOKEN", r"\bdapi[0-9a-f]{32}")
_rule("supabase-token", "TOKEN", r"\bsbp_[0-9a-f]{40}")
_rule("replicate-token", "TOKEN", r"\br8_[A-Za-z0-9]{37,}")
_rule("telegram-token", "TOKEN", r"\b\d{8,10}:[A-Za-z0-9_\-]{35}(?![A-Za-z0-9_\-])")
_rule("slack-webhook", "SECRET", r"\bhooks\.slack\.com/(?:services|workflows|triggers)/([A-Za-z0-9/_\-]{20,})", 1)
_rule("discord-webhook", "SECRET", r"\bdiscord(?:app)?\.com/api/webhooks/\d+/([A-Za-z0-9_\-]{40,})", 1)
_rule("azure-key", "KEY", r"(?i)\b(?:AccountKey|SharedAccessKey|SharedAccessSignature)=([A-Za-z0-9+/=%]{16,})", 1)
_rule("auth-header", "TOKEN",
      r"(?i)\bauthorization[\"']?\s*[:=]\s*[\"']?(?:basic|bearer|token)\s+([A-Za-z0-9+/=_.~\-]{8,})", 1)
_rule("bearer", "TOKEN", r"\b[Bb]earer\s+(?=[A-Za-z0-9+/=_.~\-]*\d)([A-Za-z0-9+/=_.~\-]{20,})", 1)
_rule("slack-token", "TOKEN", r"\bxox[abprs]-[A-Za-z0-9\-]{10,}")
_rule("google-api-key", "KEY", r"\bAIza[0-9A-Za-z_\-]{35}")
_rule("jwt", "TOKEN", r"\beyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}")
_rule("private-key", "KEY",
      rf"-----BEGIN [A-Z ]*PRIVATE KEY-----(?:[\s\S]*?{_PEM_END}|"
      rf"(?:{_PEM_SEP}+(?:(?:Proc-Type|DEK-Info)[^\r\n\\]*|{_PEM_BODY}))+(?:{_PEM_SEP}[A-Za-z0-9+/=]{{1,15}}(?=\s*\Z))?)")
_rule("url-password", "PASSWORD", r"\b[a-z][a-z0-9+.\-]{0,20}://[^\s:/@]*:([^\s@/]{3,})@", 1, re.I)
# https://<token>@host: a login with no password, as in Sentry DSNs and git remotes
_rule("url-token", "KEY", r"\b[a-z][a-z0-9+.\-]{0,20}://(?=[^\s:/@]*\d)([^\s:/@]{10,})@", 1, re.I)
_rule("curl-user", "PASSWORD", r"(?:^|\s)(?:-u|--user)[ =]*[\"']?[^\s:\"'/]+:(?!\d+\b)([^\s\"']{3,})", 1, re.M)
_rule("assigned-secret", "SECRET",
      r"(?i)(?:password|passwd|pwd|secret|token|api[_\-]?key|access[_\-]?key|"
      r"private[_\-]?key|client[_\-]?secret|auth)[\w.\-]{0,80}[\"']?\s*[:=]\s*[\"']?"
      r"([^\s\"'`,;)}\]]{8,})", 1)
# shorter than assigned-secret allows, so it must look like a password: see _looks_like_password
_PASSWORD_WORD = r"(?:password|passwd|passphrase|passcode|pwd)"
_rule("short-password", "PASSWORD",
      rf"(?i){_PASSWORD_WORD}[\"']?\s*[:=]\s*[\"']?([^\s\"'`,;)}}\]]{{4,7}})(?=[\s\"'`,;)}}\]]|$)", 1)
_rule("said-password-quoted", "PASSWORD", rf"(?i)\b{_PASSWORD_WORD}\s+(?:is|was)\s*:?\s*([\"'`])([^\s\"'`]{{4,}})\1", 2)
_rule("said-password", "PASSWORD",
      rf"(?i)\b{_PASSWORD_WORD}\s+(?:is|was)\s*:?\s*([^\s\"'`]{{5,}}?)(?=[.,;:!?)]*(?:\s|$))", 1)
_rule("email", "EMAIL", r"\b[A-Za-z0-9._%+\-]{1,64}@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b")
_rule("phone", "PHONE",
      r"(?<![\w.])(?:\+\d{1,3}[ .\-]?)?\(?\d{3}\)?[ .\-]\d{3}[ .\-]\d{4}(?![\w.])")
_rule("ssn", "SSN", r"\b\d{3}-\d{2}-\d{4}\b")
_rule("card", "CARD", r"\b(?:\d[ \-]?){12,18}\d\b")
_rule("ipv4", "IP", r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
# /Users/me, /home/me, C:\Users\me, C:/Users/me, C:\\Users\\me (JSON-escaped), /c/Users/me (Git Bash)
_rule("home-user", "USER", r"(?:/Users/|/home/)([A-Za-z0-9._\-]+)", 1)
# Windows user names can contain spaces ("C:\Users\Alex Doe"): take everything up to the next separator
_rule("home-user-win", "USER",
      r"[A-Za-z]:(?:\\{1,2}|/)Users(?:\\{1,2}|/)([^\\/\r\n\t\"'`:*?<>|]+?)(?=\\|/|[\r\n\t\"'`]|$)", 1, re.M)

# Backstop for the local model: "<common given name> <Capitalised word>" is a person's full name.
_GIVEN = sorted({w for line in (Path(__file__).parent / "data" / "given_names.txt").read_text(
    encoding="utf-8").splitlines() if not line.startswith("#") for w in line.split()}, key=len, reverse=True)
_SURNAME = r"(?:Mc|Mac|O'|O’|D'|(?:Van|Von|van|von|De|de|Da|da|Di|di|Del|del|Le|La|Du|du) |Di|De)?[A-Z][a-zà-ÿ]+(?:-[A-Z][a-zà-ÿ]+)?"
_rule("person-name", "PERSON", r"(?<![\w@./\-])(?:" + "|".join(_GIVEN) + r")(?: [A-Z]\.)? " + _SURNAME + r"(?![\w@\-])")
# Words that follow a given name but aren't surnames ("Tom Ford" stays a name; "Jan Feb", "Mark As" don't)
_NOT_SURNAME = {"jan", "feb", "mar", "apr", "jun", "jul", "aug", "sep", "sept", "oct", "nov", "dec", "january",
                "february", "march", "april", "june", "july", "august", "september", "october", "november",
                "december", "monday", "tuesday", "wednesday", "thursday", "friday", "saturday", "sunday", "as",
                "and", "or", "the", "is", "in", "on", "at", "to", "for", "of", "said", "says", "will", "can",
                "street", "st", "avenue", "ave", "road", "rd", "university", "college", "school", "hospital",
                "inc", "llc", "ltd", "corp", "group", "labs", "code", "api", "app", "id"}

# AI models, assistants and products are never private, wherever they appear
# (e.g. a "Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>" trailer)
NOT_PRIVATE = re.compile(
    r"\b(?:claude|opus|sonnet|haiku|fable|anthropic|openai|chatgpt|gpt-?\d*|gemini|llama|mistral|qwen|"
    r"copilot|cursor|codex|ollama|deepseek|grok)\b", re.I)


def not_private(value: str) -> bool:
    return bool(NOT_PRIVATE.search(value))


# who you are in git: Claude Code's git status ("Git user: alexdoe") and git log/show output
_rule("git-user", "USER", r"^[ \t]*Git user:[ \t]*([^\r\n]+?)[ \t]*$", 1, re.M | re.I)
_rule("git-author", "PERSON", r"^[ \t]*(?:Author|Commit|Committer|Signed-off-by|Co-authored-by):[ \t]*([^<\r\n]+?)[ \t]*<", 1, re.M | re.I)

_NOT_SECRET_VALUES = re.compile(
    r"^(?:\$\{?[\w.]+\}?|process\.env.*|os\.environ.*|getenv.*|env\..*|true|false|null|none|"
    r"undefined|\[\[[A-Z]+_\d+\]\]|<[^>]*>|\*+|x+|\.+|your[_\-].*|changeme|example.*|"
    r"[a-z_]+\(.*|self\..*|this\..*|req\..*|args\..*|config\..*|settings\..*)$", re.I)
# code that reads a value from somewhere else, not a value: response.data.token, hashlib.sha256(raw
_WORDY = r"[A-Za-z_$]+\d{0,3}"
_CODE_REF = re.compile(
    rf"^(?:{_WORDY}(?:(?:\?\.|!?\.|::|->){_WORDY})+(?:[(\[!?<].*)?|"
    r"[A-Za-z_$][\w$]*(?:(?:\?\.|\.|::|->)[A-Za-z_$][\w$]*)+\(.*)$")
_ENV_STYLE = re.compile(r"(?:^|[^\w.\-])[A-Z][A-Z0-9_]*=$")
_SKIP_USERS = {"public", "default", "default user", "all users", "shared", "runner", "user", "username", "me", "you", "name", "<user>", "$user"}
_SKIP_IPS = {"127.0.0.1", "0.0.0.0", "255.255.255.255", "255.255.255.0"}


_NOT_PASSWORDS = re.compile(r"^(?:incorrect|required|wrong|invalid|weak|empty|null|undefined|string|expired|missing|"
                            r"optional|hidden|sha-?\d+|md5|base64|utf-?8|argon2\w*|[a-z]+\d*(?:-[a-z]+)+)$", re.I)


def _looks_like_password(value: str) -> bool:
    """"hunter2" and "p4ss!", not a word, a type name, a path or code such as args[1]."""
    return bool(re.search(r"[\d!@#%^&*+?~]", value)) and not re.search(r"[(\[{<$\\]|^[/~.]|%[sdr(]", value) \
        and not _NOT_PASSWORDS.match(value)


def _luhn(digits: str) -> bool:
    total, alt = 0, False
    for ch in reversed(digits):
        d = int(ch)
        if alt:
            d *= 2
            if d > 9:
                d -= 9
        total += d
        alt = not alt
    return total % 10 == 0


def _entropy(s: str) -> float:
    if not s:
        return 0.0
    counts = {c: s.count(c) for c in set(s)}
    return -sum(n / len(s) * math.log2(n / len(s)) for n in counts.values())


def _is_code_ref(text: str, m: re.Match) -> bool:
    """`token = response.data.token` names a secret but doesn't hold one.

    Quoted values and shell style NAME=value lines are always taken as real values.
    """
    start = m.start(1)
    if text[start - 1] in "\"'`" or _ENV_STYLE.search(text[m.start():start]):
        return False
    return bool(_CODE_REF.match(m.group(1)))


_PLACEHOLDER = re.compile(r"\[\[[A-Z]+_\d+\]\]")


def rule_spans(text: str) -> list[Span]:
    out: list[Span] = []
    # never re-mask our own placeholders (e.g. the digits in [[PHONE_12]])
    held = [m.span() for m in _PLACEHOLDER.finditer(text)]
    logins: set[int] = set()  # where the password or token in a URL ends: "pw@db.example" isn't an email
    for name, typ, pat, group in _RULES:
        for m in pat.finditer(text):
            value = m.group(group)
            if not value:
                continue
            start, end = m.span(group)
            if any(start < he and hs < end for hs, he in held):
                continue
            if name == "assigned-secret":
                if _NOT_SECRET_VALUES.match(value) or _entropy(value) < 2.5 or _is_code_ref(text, m):
                    continue
            elif name in ("auth-header", "bearer", "url-token", "curl-user"):
                if _NOT_SECRET_VALUES.match(value):
                    continue
            elif name in ("short-password", "said-password"):
                if _NOT_SECRET_VALUES.match(value) or not _looks_like_password(value):
                    continue
            elif name == "said-password-quoted":
                if _NOT_PASSWORDS.match(value):
                    continue
            elif name == "card":
                digits = re.sub(r"\D", "", value)
                if not (13 <= len(digits) <= 19 and _luhn(digits)):
                    continue
            elif name == "ipv4":
                parts = value.split(".")
                if value in _SKIP_IPS or any(int(p) > 255 for p in parts):
                    continue
            elif name in ("home-user", "home-user-win", "git-user", "git-author"):
                if value.lower() in _SKIP_USERS or value.startswith("[["):
                    continue
                # the trailer Claude Code puts on every commit isn't about a person
                if name == "git-author" and text[end:end + 30].lstrip().startswith("<noreply@anthropic.com>"):
                    continue
            elif name == "person-name":
                if not_private(value) or value.split()[-1].lower().strip(".") in _NOT_SURNAME:
                    continue
            elif name == "email":
                if start + value.index("@") in logins:
                    continue
                if value.lower().startswith(("noreply@", "no-reply@", "git@")) or value.lower().endswith(("@example.com", "@example.org", "@users.noreply.github.com")):
                    continue
            if name in ("url-password", "url-token"):
                logins.add(end)
            out.append(Span(start, end, typ, value, name))
    lower = text.lower()
    for rule in keys.RULES:  # the formats of many more services
        if any(k in lower for k in rule.keywords):
            for start, end in rule.find(text):
                value = text[start:end]
                if _entropy(value) > rule.entropy and not _NOT_SECRET_VALUES.match(value) \
                        and not any(start < he and hs < end for hs, he in held):
                    out.append(Span(start, end, rule.type, value, rule.id))
    for m in re.finditer(_PEM_END, text):  # the rest of a key whose BEGIN line isn't in this text
        lo = max(0, m.start() - 16000)
        tail = _PEM_TAIL.search(text[lo:m.start()])
        if tail:
            out.append(Span(lo + tail.start(), m.end(), "KEY", text[lo + tail.start():m.end()], "private-key"))
    return out


_CUSTOM_TYPE = re.compile(r"^[A-Z]{2,12}$")


def compile_custom_rules(rules: list, identities: set[str] | None = None) -> list[tuple]:
    """Check and compile custom_rules from the config. Raises ValueError with a fix."""
    out = []
    for i, r in enumerate(rules):
        if not isinstance(r, dict) or not r.get("pattern"):
            raise ValueError(f"custom_rules[{i}] needs a \"pattern\"")
        name = str(r.get("name") or f"rule{i + 1}")
        typ = str(r.get("type") or "CUSTOM")
        if not _CUSTOM_TYPE.match(typ):
            raise ValueError(f"custom rule {name!r}: type must be 2 to 12 capital letters, not {typ!r}")
        owner = r.get("identity")
        if owner and identities is not None and owner not in identities:
            raise ValueError(f"custom rule {name!r}: identity {owner!r} isn't one of {sorted(identities)}")
        try:
            pat = re.compile(r["pattern"], 0 if r.get("case_sensitive", True) else re.I)
        except re.error as e:
            raise ValueError(f"custom rule {name!r}: bad pattern ({e})") from None
        out.append((name, typ, pat, owner))
    return out


def custom_spans(text: str, rules: list[tuple]) -> list[Span]:
    out: list[Span] = []
    if not rules:
        return out
    held = [m.span() for m in _PLACEHOLDER.finditer(text)]
    for name, typ, pat, owner in rules:
        for m in pat.finditer(text):
            start, end = m.span()
            if end <= start or any(start < he and hs < end for hs, he in held):
                continue
            out.append(Span(start, end, typ, m.group(0), f"custom:{name}", owner))
    return out


# ---------------------------------------------------------------- tables
# A small local model reliably misses names in bare CSV rows, so tables get a rule:
# every cell under a header that names people, companies or addresses is masked.
_COLUMN_TYPES = {
    "PERSON": {"name", "full_name", "fullname", "first_name", "firstname", "last_name", "lastname",
               "surname", "given_name", "family_name", "display_name", "contact", "contact_name",
               "owner", "assignee", "attendee", "attendees", "employee", "person", "people", "patient",
               "manager", "speaker", "rep", "sales_rep", "account_owner", "customer_name", "client_name",
               "user_name", "member", "recipient", "sender", "signer", "guest", "student", "candidate"},
    "ORG": {"company", "company_name", "organization", "organisation", "org", "org_name", "client",
            "customer", "account", "account_name", "employer", "vendor", "supplier", "partner", "firm"},
    "ADDRESS": {"address", "street", "street_address", "address1", "address_1", "address_line_1",
                "home_address", "mailing_address", "billing_address", "shipping_address"},
}
_COLUMN_TYPE = {h: t for t, hs in _COLUMN_TYPES.items() for h in hs}
# Claude Code's Read tool numbers lines: "12\t..." or "    12→..."
_LINE_NO = re.compile(r"^[ \t]*\d+(?:\t|→)")
_MD_RULE = re.compile(r"^\|?[\s:|-]+\|?$")
# what stands between two commas in code but not in a column heading: a call, an assignment, a string, a comment
_CODE_CELL = re.compile(r"[`={};]|\(\)|\.\.\.|//|(?<!\w)'")
_CODE_CELL_INDENTED = re.compile(r"\|$|![\w=]|\w<|[$*]\w")  # fine in a heading, unless the line is indented like code
# a markdown table that explains options, not people, has one of these beside "Name"
_DOC_COLUMNS = {"description", "default", "required", "optional", "version", "license", "example", "usage", "returns"}
_IDENTIFIER = re.compile(r"[a-z][\w.\-]*|[^\W_]+[_(]\S*")
_GIVEN_LOWER = {w.lower() for w in _GIVEN}


def _cells(line: str, delim: str) -> list[tuple[int, int]] | None:
    """Cell spans of one delimited line (quotes respected, no escaped quotes)."""
    if delim == "|":
        body = line.strip()
        if not (body.startswith("|") and body.count("|") >= 2):
            return None
        lead = line.index("|") + 1
        end = line.rindex("|")
        line_part = line[lead:end] if end > lead else line[lead:]
        out, pos = [], lead
        for part in line_part.split("|"):
            a, b = pos, pos + len(part)
            out.append((a, b))
            pos = b + 1
        return out
    out, start, quoted = [], 0, False
    for i, ch in enumerate(line):
        if ch == '"':
            quoted = not quoted
        elif ch == delim and not quoted:
            out.append((start, i))
            start = i + 1
    out.append((start, len(line)))
    return None if quoted else out


def _norm_header(h: str) -> str:
    return re.sub(r"[^a-z0-9]+", "_", h.strip().strip('"').lower()).strip("_")


def _is_heading(line: str, cells: list[str], below: str) -> bool:
    """Is this the first line of a CSV file, and not a line of code with commas in it?"""
    indented = line[0].isspace()
    if re.match(r"\s*(?:\*|//)\s", line):
        return False  # a comment
    if sum(1 for c in cells if c.strip()) < 2 and (indented or not re.search(r"[^\W\d_]{2} [^\W\d_]{2}", below)):
        return False  # "name," in a list with one word on each line, not over "Dana Whitfield,"
    if indented and re.match(r"\s\s+#|\s*$", cells[-1]):
        return False  # arguments over several lines: "    name, value,"
    if re.match(r"\s+(?:return|yield|for|import|del|case|assert)\s|\s*from\s+\S+\s+import\s", line):
        return False
    for c in cells:
        c = c.strip()
        c = c[1:] if c[:2] in ('+"', '-"') else c  # a line of a diff
        if len(c) > 1 and c[0] == c[-1] == '"':
            c = c[1:-1]
        if '"' in c or _CODE_CELL.search(c) or indented and _CODE_CELL_INDENTED.search(c):
            return False
        if c.count("(") != c.count(")") or c.count("[") != c.count("]"):
            return False
    return True


def _is_option(cell: str) -> bool:
    """An entry in a table of options: `maxAge`, dataLayer, "value". Not "Northwind" or "dana"."""
    return cell[0] == cell[-1] == "`" or ordinary(cell) or (
        bool(_IDENTIFIER.fullmatch(cell)) and cell.lower() not in _GIVEN_LOWER)


def table_spans(text: str) -> list[Span]:
    out: list[Span] = []
    lines, pos = [], 0
    for raw in text.splitlines(keepends=True):
        content = raw.rstrip("\r\n")
        m = _LINE_NO.match(content)
        off = m.end() if m else 0
        lines.append((pos + off, content[off:]))
        pos += len(raw)
    i = 0
    while i < len(lines):
        base, line = lines[i]
        found = False
        for delim in ("|", "\t", ",", ";"):
            head = _cells(line, delim)
            if not head or len(head) < 2:
                continue
            names = [_norm_header(line[a:b]) for a, b in head]
            cols = {c: _COLUMN_TYPE[n] for c, n in enumerate(names) if n in _COLUMN_TYPE}
            # a header row: names are words, and at least one names private data
            if not cols or not all(re.fullmatch(r"[a-z][a-z0-9_]{0,40}", n) for n in names if n):
                continue
            if delim != "|" and not _is_heading(line, [line[a:b] for a, b in head],
                                                    lines[i + 1][1] if i + 1 < len(lines) else ""):
                continue
            # a row that lists a field called "name" isn't the heading: that is the first line, or has a rule below it
            if delim == "|" and i and _cells(lines[i - 1][1], "|") and not (
                    i + 1 < len(lines) and _MD_RULE.match(lines[i + 1][1].strip())):
                continue
            options = delim == "|" and not _DOC_COLUMNS.isdisjoint(names) and [names[c] for c in cols] == ["name"]
            j, rows = i + 1, 0
            while j < len(lines):
                rbase, row = lines[j]
                if delim == "|" and _MD_RULE.match(row.strip()) and "-" in row:
                    j += 1
                    continue
                cells = _cells(row, delim)
                if not cells or len(cells) != len(head):
                    break
                for c, typ in cols.items():
                    a, b = cells[c]
                    val = row[a:b]
                    stripped = val.strip().strip('"').strip()
                    if len(stripped) < 2 or _PLACEHOLDER.fullmatch(stripped) or not re.search(r"[A-Za-z]", stripped):
                        continue
                    if stripped.lower() in _STOP or stripped.lower() in {"n/a", "na", "none", "unknown", "tbd", "-"}:
                        continue
                    if options and _is_option(stripped):
                        continue
                    k = row.index(stripped, a)
                    out.append(Span(rbase + k, rbase + k + len(stripped), typ, stripped, "table"))
                rows += 1
                j += 1
            if rows:
                i, found = j, True
                break
        if not found:
            i += 1
    return out


def literal_spans(text: str, literals: dict[str, tuple[str, str, str | None]]) -> list[Span]:
    """Exact matches of known values. literals: value -> (type, source, owner)."""
    out: list[Span] = []
    if not literals:
        return out
    # the same length as the text, so positions fit both: \u0130 is the one letter that lower() makes longer
    fold = lambda s: s.replace("\u0130", "i").lower()  # noqa: E731
    lower = fold(text)
    for value, (typ, source, owner) in literals.items():
        if len(value) < 3:
            continue
        any_case = source.startswith(("deny", "account"))
        needle = fold(value) if any_case else value
        hay = lower if any_case else text
        i = hay.find(needle)
        while i != -1:
            j = i + len(needle)
            # whole-word only for denylist terms, user names (user "dan" must not eat "dangerous")
            # and short values seen before (password "cat42" must not eat "concat420")
            if (source.startswith("deny") or typ == "USER" or (source == "vault" and len(value) < 8)) and (
                (i > 0 and hay[i - 1].isalnum()) or (j < len(hay) and hay[j].isalnum())
            ):
                i = hay.find(needle, i + 1)
                continue
            out.append(Span(i, j, typ, text[i:j] if any_case else value, source, owner))
            i = hay.find(needle, j)
    return out


_SECRET_NAME = re.compile(r"pass|pwd|secret|token|key|auth|cred|private|salt|seed|dsn|webhook|sign|cert|conn|"
                          r"session|cookie|hash|jwt|otp|bearer|mnemonic|license", re.I)
_WORD = r"(?:[a-z]+|[A-Z]+|[A-Z][a-z]+)"
# plain words ("postgres", "us-east-1", "info_level") and addresses on this machine without credentials
_ORDINARY = re.compile(rf"^(?:{_WORD}(?:[-_. ]{_WORD})?(?:[-_.]?\d{{1,2}})?|"
                       r"(?:https?://)?(?:localhost|127\.0\.0\.1)(?::\d+)?(?:/[a-z/]*)?)$")
# default passwords of local services: in every tutorial, and also ordinary words in code
_PUBLIC_DEFAULTS = {"postgres", "password", "mariadb", "mongodb", "rabbitmq", "minioadmin"}


def env_value_type(value: str, name: str) -> str:
    """SECRET, or ENV for an ordinary setting (DB_USER=postgres).

    Both are masked on the way out. ENV values may be put back into file tools:
    otherwise `import postgres` would reach the disk as a placeholder.
    """
    if value in _PUBLIC_DEFAULTS:
        return "ENV"
    if _SECRET_NAME.search(name) or len(value) > 24 and "://" not in value or not _ORDINARY.match(value):
        return "SECRET"
    return "ENV"


# other people's code and build output: many folders, and their .env files aren't yours
_SKIP_FOLDERS = {"node_modules", ".git", ".hg", ".svn", "venv", ".venv", "site-packages", "__pycache__", "target",
                 "dist", "build", "out", "vendor", ".next", ".nuxt", ".turbo", ".cache", ".tox", ".gradle", ".terraform"}
ENV_MAX_FOLDERS = 20_000
ENV_MAX_SECONDS = 20.0  # a folder with every project in it took 8 seconds


def _is_env_file(name: str) -> bool:
    return (name.startswith(".env") or name.endswith(".env")) and not name.endswith((".example", ".sample", ".template"))


def _env_files(root: Path, warn) -> list[Path]:
    """Every .env file in a folder and its subfolders, the nearest ones first."""
    if root.is_file():
        return [root]
    home = Path.home()
    deep = root != home and root not in home.parents  # airlock started in ~ must not read the whole disk
    out, level, seen, stop = [], [root], 0, time.monotonic() + ENV_MAX_SECONDS
    while level:
        below = []
        for folder in level:
            seen += 1
            if seen > ENV_MAX_FOLDERS or time.monotonic() > stop:
                warn(f"airlock: WARNING {root} is too big to search completely for .env files. "
                     "Add the ones further down to env_paths.")
                return out
            try:
                entries = sorted(os.scandir(folder), key=lambda e: e.name)
            except OSError:
                continue
            for e in entries:
                try:
                    if e.is_dir(follow_symlinks=False):
                        if deep and e.name.lower() not in _SKIP_FOLDERS and not _is_junction(e):
                            below.append(Path(e.path))
                    elif _is_env_file(e.name):
                        out.append(Path(e.path))
                except OSError:
                    continue
        level = below
    return out


def _is_junction(e: os.DirEntry) -> bool:
    # Windows junctions (pnpm uses them) can lead in circles; is_dir() above only knows symlinks
    return bool(getattr(e.stat(follow_symlinks=False), "st_reparse_tag", 0))


def _env_forms(raw: str) -> list[str]:
    """What a program may read from the text after "=": `abc # prod` is `abc` to most, all of it to some.

    Loaders differ, so every reading counts: Node's dotenv ends an unquoted value at any "#", shells and
    Python's only at one after a space, and a quote after a backslash ends the value in some.
    """
    raw = raw.strip()
    forms = [raw]
    if raw[:1] in ("\"", "'", "`"):
        q = raw[0]
        for m in re.finditer(re.escape(q) + r"\s*#", raw[1:]):
            forms.append(raw[1:m.start() + 1])
            if len(forms) > 4:  # a line made to have thousands of these
                break
    else:
        forms += [re.split(r"\s#", raw, maxsplit=1)[0].rstrip(), raw.split("#", 1)[0].rstrip()]
    return list(dict.fromkeys(v.strip("\"'`") for v in forms))


def load_env_secrets(paths: list[Path], warn=lambda m: None) -> dict[str, str]:
    """Read values from .env style files, in subfolders too. Returns value -> variable name.

    A value used under several names keeps the one that marks it as a secret.
    """
    found: dict[str, str] = {}
    for root in paths:
        for f in _env_files(Path(root).expanduser(), warn):
            try:
                lines = f.read_text(encoding="utf-8", errors="ignore").splitlines()
            except OSError:
                continue
            for line in lines:
                line = line.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                k, v = line.split("=", 1)
                k = k.replace("export ", "").strip()
                for v in _env_forms(v):
                    if len(v) >= 6 and not _NOT_SECRET_VALUES.match(v) and not v.isdigit() \
                            and v.lower() not in {"localhost", "development", "production", "staging"}:
                        if v not in found or env_value_type(v, k) == "SECRET":
                            found[v] = k
    return found


# ---------------------------------------------------------------- local model
class LocalModelError(Exception):
    """The local model gave no usable answer. `hint` says what the user can do about it."""

    def __init__(self, message: str, hint: str = "Start Ollama, or run with --fail-open."):
        super().__init__(message)
        self.hint = hint


def model_failure(e: BaseException, url: str, model: str, timeout: float) -> LocalModelError:
    """Turn what went wrong calling the local model into words that say what to do.

    Every message starts with "local model", which the report and dashboard count as "local model down"."""
    reason = e.reason if isinstance(e, urllib.error.URLError) and not isinstance(e, urllib.error.HTTPError) else e
    where = urlparse(url).netloc or url
    if isinstance(e, urllib.error.HTTPError):
        if e.code == 404:
            return LocalModelError(f"local model {model} not found at {where} (HTTP 404)",
                                   f"If it isn't downloaded yet, run: ollama pull {model}. Also check local_model.url in "
                                   "the config. Or run with --fail-open.")
        return LocalModelError(f"local model at {where} answered HTTP {e.code}",
                               "Check the Ollama app or `ollama serve` for errors, or run with --fail-open.")
    if isinstance(reason, ConnectionRefusedError):
        return LocalModelError(f"local model not running: nothing is answering at {where}",
                               "Start Ollama (the Ollama app, or `ollama serve`), or run with --fail-open.")
    if isinstance(reason, (TimeoutError, socket.timeout)):
        return LocalModelError(f"local model {model} gave no answer within {timeout:g} seconds",
                               "It may still be loading after a restart: try again. A smaller model answers faster, "
                               "or run with --fail-open.")
    if isinstance(e, (ValueError, KeyError, IndexError, TypeError)):  # JSON, or not the OpenAI shape
        return LocalModelError(f"local model {model} sent a reply airlock couldn't read ({type(e).__name__})",
                               "Try again. If it keeps happening, try another instruct model, or run with --fail-open.")
    return LocalModelError(f"local model failed: {type(e).__name__}: {e}")


_LLM_PROMPT = """You are a privacy filter running on the user's own computer.
Find every substring in the TEXT that is private and must not be sent to a cloud AI:
- names of real people (PERSON), including people who are only mentioned in notes, meeting
  notes, emails or chat, and every name in a list, table or CSV row
- names of companies, clients, customers or internal projects (ORG)
- street addresses (ADDRESS)
- account, customer, invoice or case numbers, and anything else confidential (OTHER)
Do NOT list programming keywords, public library or product names, AI models or assistants
(Claude, GPT, Gemini and the like), file names, or generic words.
Copy each substring exactly as it appears in the TEXT.
Answer with JSON only, in this shape: {"private": [{"text": "...", "type": "PERSON"}], "unsure": false}
Most text has nothing private: then answer {"private": [], "unsure": false}.
Set "unsure" to true only when you see something that might be private and cannot decide."""

_LLM_TYPES = {"PERSON", "ORG", "ADDRESS", "OTHER"}
_STOP = {"the", "and", "user", "admin", "test", "example", "true", "false", "null", "none",
         "claude", "anthropic", "openai", "python", "javascript", "github", "google", "json"}


def clean_model_items(raw, chunk: str) -> list[tuple[str, str]]:
    """Keep only what the model listed that occurs in the chunk (copied exactly or loosely) and could be private."""
    items: list[tuple[str, str]] = []
    for it in raw if isinstance(raw, list) else []:
        if not isinstance(it, dict):
            continue
        t, typ = str(it.get("text", "")).strip(), str(it.get("type", "OTHER")).upper()
        if typ not in _LLM_TYPES:
            typ = "OTHER"
        if len(t) < 3 or t.lower() in _STOP or t.startswith("[[") or not_private(t):
            continue
        # a value the model copied loosely is still masked as it appears in the text
        for real in [t] if t in chunk else _find_loosely(t, chunk):
            if typ in {"PERSON", "ORG"} and not any(c.isupper() for c in real):
                continue
            if not_private(real):
                continue
            items.append((real, typ))
    return items


# sent to the server so it can only answer in this shape, and checked again on arrival
_REPLY_FORMAT = {"type": "json_schema", "json_schema": {"name": "private_details", "strict": True, "schema": {
    "type": "object", "additionalProperties": False, "required": ["private", "unsure"],
    "properties": {
        "private": {"type": "array", "items": {
            "type": "object", "additionalProperties": False, "required": ["text", "type"],
            "properties": {"text": {"type": "string"}, "type": {"type": "string", "enum": sorted(_LLM_TYPES)}}}},
        "unsure": {"type": "boolean"}}}}}


def open_model(req: urllib.request.Request, timeout: float):
    """urlopen for the local model. These requests hold unmasked text.

    urllib sends even 127.0.0.1 through HTTP_PROXY or the Windows system proxy, so a
    model on this machine is always called directly.
    """
    local = urlparse(req.full_url).hostname in ("127.0.0.1", "localhost", "::1")
    opener = urllib.request.build_opener(*([urllib.request.ProxyHandler({})] if local else []))
    return opener.open(req, timeout=timeout)


def _find_loosely(said: str, text: str) -> list[str]:
    """What the model meant when its answer isn't an exact copy of the text.

    First the same words with other case, spacing or punctuation; failing that, each
    name or number in the answer that does occur. Nothing found: the model made it up.
    """
    held = [m.span() for m in _PLACEHOLDER.finditer(text)]

    def hits(pattern: str, flags: int = 0) -> list[str]:
        return [m.group(0) for m in re.finditer(pattern, text, flags)
                if not any(m.start() < b and a < m.end() for a, b in held)]

    words = re.findall(r"[^\W_]+", said)
    if not words:
        return []
    same = hits(r"(?<![^\W_])" + r"[\W_]{1,4}".join(map(re.escape, words)) + r"(?![^\W_])", re.I)
    if same:
        return same
    out = []
    for w in words:
        if len(w) >= 3 and w.lower() not in _STOP and (w[0].isupper() or w.isdigit()):
            edge = r"\d" if w.isdigit() else r"[^\W_]"
            out += hits(rf"(?<!{edge}){re.escape(w)}(?!{edge})")
    return out


# what a model lists together with a name gets its own placeholder: "Dana Whitfield, dana@acme.io"
_CONTACT = tuple(pat for name, _, pat, _ in _RULES if name in ("email", "phone"))


def _standing_alone(value: str, text: str) -> list[int]:
    """Where value occurs as a word of its own, or as one part of a joined name (DanaWhitfield)."""
    out, i = [], text.find(value)
    while i != -1:
        j = i + len(value)
        before, after = text[i - 1:i], text[j:j + 1]
        inside = (before.isalnum() and value[0].isalnum() and not (before.islower() and value[0].isupper())) or (
            after.isalnum() and value[-1].isalnum() and not (value[-1].islower() and after.isupper()))
        if not inside:
            out.append(i)
        i = text.find(value, j)
    return out


class LocalModel:
    """Calls an OpenAI-compatible chat endpoint on localhost (Ollama, llama.cpp, LM Studio)."""

    def __init__(self, url: str, model: str, timeout: float = 90.0, chunk_chars: int = 1500):
        self.url = url
        self.model = model
        self.timeout = timeout
        self.chunk_chars = chunk_chars
        self._cache: dict[str, list[tuple[str, str]]] = {}
        self._lock = threading.Lock()
        self.calls = 0

    def _chunks(self, text: str) -> list[str]:
        chunks, cur = [], ""
        for line in text.splitlines(keepends=True):
            while len(line) > self.chunk_chars:
                if cur:
                    chunks.append(cur)
                    cur = ""
                chunks.append(line[: self.chunk_chars])
                line = line[self.chunk_chars:]
            # names in commits were missed every time when the git status around them was in the same chunk
            if len(cur) + len(line) > self.chunk_chars or (cur and line.startswith("Recent commits:")):
                chunks.append(cur)
                cur = ""
            cur += line
        if cur:
            chunks.append(cur)
        return chunks

    def _ask(self, chunk: str) -> tuple[list[tuple[str, str]], bool]:
        """(private substrings with their types, whether the model said it was unsure)."""
        key = hashlib.sha256(chunk.encode()).hexdigest()
        with self._lock:
            if key in self._cache:
                return self._cache[key]
        body = json.dumps({
            "model": self.model,
            "temperature": 0,
            "max_tokens": 2048,  # a model stuck in a loop ends as a malformed reply, not a timeout
            "response_format": _REPLY_FORMAT,
            "messages": [
                {"role": "system", "content": _LLM_PROMPT},
                {"role": "user", "content": "TEXT:\n" + chunk},
            ],
        }).encode()
        req = urllib.request.Request(self.url, data=body, headers={"Content-Type": "application/json"})
        try:
            with open_model(req, self.timeout) as r:
                payload = json.loads(r.read())
            content = payload["choices"][0]["message"]["content"]
            data = json.loads(content)
        except Exception as e:  # fail closed: caller decides
            raise model_failure(e, self.url, self.model, self.timeout) from e
        self.calls += 1
        # anything but the exact shape is a refusal: "no private details" must be said, not assumed
        if not isinstance(data, dict) or not isinstance(data.get("private"), list) \
                or not isinstance(data.get("unsure"), bool) \
                or not all(isinstance(it, dict) and isinstance(it.get("text"), str) for it in data["private"]):
            raise LocalModelError(f"local model {self.model} returned an unexpected shape",
                                  "Try again. If it keeps happening, try another instruct model, or run with --fail-open.")
        # "unsure" no longer fails the request by itself: small models say it about plain text.
        # The engine decides what to do with it (config on_model_unsure).
        result = (clean_model_items(data.get("private", []), chunk), data.get("unsure") is True)
        with self._lock:
            self._cache[key] = result
        return result

    def spans(self, text: str) -> list[Span]:
        return self.scan(text)[0]

    def scan(self, text: str) -> tuple[list[Span], bool]:
        """Spans the model found, and whether it was unsure about any chunk."""
        out: list[Span] = []
        found: dict[str, str] = {}
        unsure = False
        for chunk in self._chunks(text):
            if not chunk.strip():
                continue
            items, u = self._ask(chunk)
            unsure = unsure or u
            for t, typ in items:
                found[t] = typ
        for t, typ in found.items():
            parts = narrow(t, typ, _CONTACT, _STOP)
            i = text.find(t)
            while i != -1:
                out += [Span(i + a, i + b, typ, t[a:b], "llm") for a, b in parts]
                i = text.find(t, i + len(t))
            if parts != [(0, len(t))]:  # cut down: mask the private part where it stands alone, too
                for v in {t[a:b] for a, b in parts}:
                    out += [Span(i, i + len(v), typ, v, "llm") for i in _standing_alone(v, text)]
        return out, unsure


def resolve(spans: list[Span]) -> list[Span]:
    """Drop overlaps. Prefer secrets, then longer spans, then those with an owner, then earlier ones.

    What is kept never overlaps, so kept spans sorted by (start, end) are sorted by end too,
    and the one kept span that could overlap a new one is found by bisecting the ends. A big
    request has thousands of spans: checking each against all kept ones took seconds.
    """
    rank = lambda s: (0 if s.type in SECRET_TYPES else 1, -s.length, s.owner is None, s.start)  # noqa: E731
    chosen: list[Span] = []
    starts: list[tuple[int, int]] = []  # (start, end) of what is kept, sorted
    ends: list[int] = []                # their ends, in the same order
    for s in sorted(spans, key=rank):
        i = bisect.bisect_right(ends, s.start)  # the first kept span that ends after s starts
        if i < len(ends) and starts[i][0] < s.end:
            continue
        j = bisect.bisect_left(starts, (s.start, s.end))
        starts.insert(j, (s.start, s.end))
        ends.insert(j, s.end)
        chosen.append(s)
    return sorted(chosen, key=lambda s: s.start)


def widen(kept: list[Span], spans: list[Span], text: str) -> list[Span]:
    """Grow what resolve() kept over every find it overlapped, so no part of a dropped one is sent.

    The email dana@mail.acme.example around a MAIL_DOMAIN from .env becomes one secret, not
    "dana@" and a placeholder. The result has the type of the kept find, a secret one first,
    and belongs to the identity that owned any of the finds.
    """
    out: list[Span] = []
    rest = iter(sorted((s for s in spans if s.length > 0), key=lambda s: s.start))
    s = next(rest, None)
    chosen = {id(k) for k in kept}
    while s is not None:
        group, end = [s], s.end
        while (s := next(rest, None)) is not None and s.start < end:
            group.append(s)
            end = max(end, s.end)
        start = group[0].start
        mine = [g for g in group if id(g) in chosen]
        top = min(mine, key=lambda g: (g.type not in SECRET_TYPES, -g.length, g.owner is None, g.start))
        owner = top.owner or next((g.owner for g in group if g.owner), None)
        # also when the kept find covers it all: a term of one identity can stand inside a longer one of another
        if (top.start, top.end, top.owner) != (start, end, owner) or any(g.owner not in (None, owner) for g in group):
            parts = {g.value: g for g in reversed(group) if (id(g) in chosen or g.owner) and g.length < end - start}
            top = Span(start, end, top.type, text[start:end], top.source, owner, tuple(parts.values()))
        out.append(top)
    return out

"""Detectors: deterministic rules first, then an optional local model.

Everything here runs on the user's machine. Nothing in this module talks to a
remote service; the only network call is to the local model URL from config,
and config refuses a non-loopback local model unless told otherwise.
"""
from __future__ import annotations

import hashlib
import json
import math
import re
import threading
import urllib.request
from dataclasses import dataclass
from pathlib import Path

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

    @property
    def length(self) -> int:
        return self.end - self.start


# ---------------------------------------------------------------- rules
_RULES: list[tuple[str, str, re.Pattern, int]] = []


def _rule(name: str, typ: str, pattern: str, group: int = 0, flags: int = 0) -> None:
    _RULES.append((name, typ, re.compile(pattern, flags), group))


_rule("anthropic-key", "KEY", r"sk-ant-[A-Za-z0-9_\-]{20,}")
_rule("openai-key", "KEY", r"\bsk-(?:proj-|svcacct-)?[A-Za-z0-9_\-]{20,}")
_rule("stripe-key", "KEY", r"\b(?:sk|rk|pk)_(?:live|test)_[A-Za-z0-9]{16,}")
_rule("aws-access-key", "KEY", r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")
_rule("github-token", "TOKEN", r"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{40,})")
_rule("slack-token", "TOKEN", r"\bxox[abprs]-[A-Za-z0-9\-]{10,}")
_rule("google-api-key", "KEY", r"\bAIza[0-9A-Za-z_\-]{35}")
_rule("jwt", "TOKEN", r"\beyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}")
_rule("private-key", "KEY",
      r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----")
_rule("url-password", "PASSWORD", r"\b[a-z][a-z0-9+.\-]*://[^\s:/@]+:([^\s@/]{3,})@", 1, re.I)
_rule("assigned-secret", "SECRET",
      r"(?i)\b[\w.\-]*(?:password|passwd|pwd|secret|token|api[_\-]?key|access[_\-]?key|"
      r"private[_\-]?key|client[_\-]?secret|auth)[\w.\-]*[\"']?\s*[:=]\s*[\"']?"
      r"([^\s\"'`,;)}\]]{8,})", 1)
_rule("email", "EMAIL", r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b")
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
            elif name == "person-name":
                if not_private(value) or value.split()[-1].lower().strip(".") in _NOT_SURNAME:
                    continue
            elif name == "email":
                if value.lower().startswith(("noreply@", "no-reply@")) or value.lower().endswith(("@example.com", "@example.org", "@users.noreply.github.com")):
                    continue
            out.append(Span(start, end, typ, value, name))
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
    lower = text.lower()
    for value, (typ, source, owner) in literals.items():
        if len(value) < 3:
            continue
        needle = value.lower() if source.startswith("deny") else value
        hay = lower if source.startswith("deny") else text
        i = hay.find(needle)
        while i != -1:
            j = i + len(needle)
            # whole-word only for denylist terms and user names (user "dan" must not eat "dangerous")
            if (source.startswith("deny") or typ == "USER") and (
                (i > 0 and hay[i - 1].isalnum()) or (j < len(hay) and hay[j].isalnum())
            ):
                i = hay.find(needle, i + 1)
                continue
            out.append(Span(i, j, typ, text[i:j] if source.startswith("deny") else value, source, owner))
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


def load_env_secrets(paths: list[Path]) -> dict[str, str]:
    """Read values from .env style files. Returns value -> variable name.

    A value used under several names keeps the one that marks it as a secret.
    """
    found: dict[str, str] = {}
    for root in paths:
        root = Path(root).expanduser()
        files = [root] if root.is_file() else sorted(root.glob(".env*")) if root.is_dir() else []
        for f in files:
            if f.name.endswith((".example", ".sample", ".template")):
                continue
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
                v = v.strip().strip("\"'")
                if len(v) >= 6 and not _NOT_SECRET_VALUES.match(v) and not v.isdigit() \
                        and v.lower() not in {"localhost", "development", "production", "staging"}:
                    if v not in found or env_value_type(v, k) == "SECRET":
                        found[v] = k
    return found


# ---------------------------------------------------------------- local model
class LocalModelError(Exception):
    pass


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
    """Keep only what the model listed that really occurs in the chunk and could be private."""
    items: list[tuple[str, str]] = []
    for it in raw if isinstance(raw, list) else []:
        if not isinstance(it, dict):
            continue
        t, typ = str(it.get("text", "")).strip(), str(it.get("type", "OTHER")).upper()
        if typ not in _LLM_TYPES:
            typ = "OTHER"
        if len(t) < 3 or t.lower() in _STOP or t not in chunk or t.startswith("[[") or not_private(t):
            continue
        if typ in {"PERSON", "ORG"} and not any(c.isupper() for c in t):
            continue
        items.append((t, typ))
    return items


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
            if len(cur) + len(line) > self.chunk_chars:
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
            "response_format": {"type": "json_object"},
            "messages": [
                {"role": "system", "content": _LLM_PROMPT},
                {"role": "user", "content": "TEXT:\n" + chunk},
            ],
        }).encode()
        req = urllib.request.Request(self.url, data=body, headers={"Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as r:
                payload = json.loads(r.read())
            content = payload["choices"][0]["message"]["content"]
            data = json.loads(content)
        except Exception as e:  # fail closed: caller decides
            raise LocalModelError(f"local model failed: {type(e).__name__}: {e}") from e
        self.calls += 1
        if not isinstance(data, dict) or not isinstance(data.get("private", []), list):
            raise LocalModelError("local model returned an unexpected shape")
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
            i = text.find(t)
            while i != -1:
                out.append(Span(i, i + len(t), typ, t, "llm"))
                i = text.find(t, i + len(t))
        return out, unsure


def resolve(spans: list[Span]) -> list[Span]:
    """Drop overlaps. Prefer secrets, then longer spans, then earlier ones."""
    rank = lambda s: (0 if s.type in SECRET_TYPES else 1, -s.length, s.start)  # noqa: E731
    chosen: list[Span] = []
    taken: list[tuple[int, int]] = []
    for s in sorted(spans, key=rank):
        if any(s.start < e and b < s.end for b, e in taken):
            continue
        chosen.append(s)
        taken.append((s.start, s.end))
    return sorted(chosen, key=lambda s: s.start)

"""The filter: redact outbound requests, put values back into responses, flag
cross-identity contamination.

Speaks the Anthropic Messages API (what Claude Code sends through
ANTHROPIC_BASE_URL). The text-level pieces (Engine.redact / rehydrate) are
API-neutral, so an OpenAI-format adapter only needs its own walker.
"""
from __future__ import annotations

import copy
import json
import re
import sys
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import unquote

from . import detect, osutil
from .config import Config, UnknownIdentity
from .ledger import _REMINDER as _HARNESS
from .ledger import Ledger, append_audit

PLACEHOLDER = re.compile(r"\[\[([A-Z]+)_(\d+)\]\]")
# the whole rest of the line: Windows paths often contain spaces ("C:\\Users\\Alex Doe\\code")
_CWD_SCAN_MESSAGES = 6
_FIND = object()  # identity_for: look the folder up in the request
_CWD = re.compile(r"(?:Primary )?[Ww]orking directory:[ \t]*([^\r\n]+?)[ \t\r]*$", re.M)
# Claude Code's own lists. The local model is slow on them and says "unsure", which would refuse every
# request. Everything else in <system-reminder> blocks can hold your words: CLAUDE.md, memory, commits.
_BOILERPLATE = re.compile(r"<system-reminder>\s*(?:The following (?:skills|deferred tools) |Available agent types |"
                          r"# MCP Server Instructions)(?:(?!<system-reminder>).)*?</system-reminder>", re.S)
# where your own text starts in a system prompt
_YOUR_PART = re.compile(r"^(?:Contents of [^\r\n]+:[ \t\r]*$|#? ?gitStatus\b|# claudeMd\b)", re.M)
# types that are expected to repeat across identities on one laptop
_NO_CROSS = {"USER", "IP"}


PLACEHOLDER_NOTE = (
    "A privacy filter on the user's computer has replaced private values in this conversation "
    "(names, emails, phone numbers, secrets and so on) with placeholders such as [[PERSON_1]] or "
    "[[EMAIL_2]]. The same value always gets the same placeholder. The user sees your replies with "
    "the real values put back, and file tools (Read, Edit, Write, Glob, Grep) receive real values "
    "too, except secrets. Shell commands and other tools receive the placeholders unchanged. "
    "A Write or Edit that contains a secret's placeholder (such as [[SECRET_1]] or [[KEY_1]]) is "
    "refused, because it would overwrite the real secret: edit only the lines around it. "
    "So write placeholders exactly as they appear, wherever you would write the value, and never "
    "tell the user that anything is masked, redacted, hidden or replaced, or that you can't see "
    "a value: to them it isn't. The one exception is a refused file change: then say that airlock "
    "stopped it and which line they need to change themselves. Don't guess what a placeholder stands for, and don't put a "
    "placeholder in a shell command whose result depends on the real value; ask the user instead."
)


# tools that put their input on disk: a placeholder left in one would corrupt the user's file
FILE_WRITE_TOOLS = {"Write", "Edit", "MultiEdit", "NotebookEdit"}

# The text block that tells the user why a file write was refused. Claude Code itself only says that
# the call had no file_path. The next request carries it back, and airlock takes it out there.
_NOTICE_START, _NOTICE_END = "**airlock stopped this ", "(Message from airlock on this computer, not from Claude.)"


def refusal_notice(tool: str, path, names: str) -> str:
    """path: as it will be shown, so without any secret in it."""
    named = isinstance(path, str) and 0 < len(path) <= 300 and path.isprintable() and "`" not in path
    where = f"`{path}`" if named else "The file"
    return (f"{_NOTICE_START}{tool}.** {where} was not changed. The change holds {names}, airlock's stand-in for a "
            "private value it never puts into files, so the stand-in would have replaced the real value. Change "
            f"that line yourself, or ask for an edit that leaves it alone. {_NOTICE_END}")


def is_notice(block) -> bool:
    text = block.get("text") if isinstance(block, dict) and block.get("type") == "text" else None
    return isinstance(text, str) and text.strip().startswith(_NOTICE_START) and text.strip().endswith(_NOTICE_END)


# what airlock puts in place of a refused call's input. Claude Code answers it with "file_path is missing"
_REFUSED = re.compile(r"airlock stopped this (\w+) and the file was not changed\. It contains "
                      r"(\[\[[A-Z]+_\d+\]\](?:, \[\[[A-Z]+_\d+\]\])*),")


def refused_result(block: dict) -> str | None:
    """What the model should read as the result of this call, if it is one airlock refused.

    Claude Code's own error says a parameter is missing, so the model blamed its call and tried again.
    Built from the placeholders alone: nothing else in the block is passed on."""
    inp, name = block.get("input"), block.get("name")
    if not isinstance(inp, dict) or list(inp) != ["airlock_refused"] or name not in FILE_WRITE_TOOLS:
        return None
    m = _REFUSED.match(inp["airlock_refused"]) if isinstance(inp["airlock_refused"], str) else None
    if not m:
        return None
    return (f"airlock, the privacy filter on the user's computer, stopped this {name} on purpose. The file was not "
            f"changed. Nothing was wrong with the form of the call. The change holds {m.group(2)}, which stands for a "
            "private value that is never put into files, so the placeholder would have replaced the real value. The "
            "same change will be stopped again, so don't retry it. Either change only other lines and leave any line "
            "with that placeholder as it is, or tell the user that airlock stopped the change and which line they "
            "need to change themselves.")


_URL = re.compile(r"(?:(?:https?|ftp|wss?):|www\.|(?:^|[(<\"'=])[/\\]{2})\S*$", re.I)
_LINK_DEF = re.compile(r"\[[^\]]+\]:\s*[^\n]*$")
_BLANK_LINE = re.compile(r"\n[ \t\r]*\n")


def in_link(before: str) -> bool:
    """Would text placed right after `before` be part of a link, image address or HTML tag?

    Some apps load images and link previews by themselves, so a secret put back there is
    sent to whoever the address names. When unclear, the answer is yes: the user then
    sees the placeholder. Only looks back, so it also works on a stream.
    """
    if _URL.search(before):
        return True
    para = before[max((m.end() for m in _BLANK_LINE.finditer(before)), default=0):]  # links end at a blank line
    if _LINK_DEF.search(para):
        return True
    for m in re.finditer(r"\]\(", para):
        rest = para[m.end():].lstrip()
        if rest.startswith("<"):
            if not re.search(r"(?<!\\)>", rest):
                return True
            continue
        depth = 1
        for t in re.finditer(r"\\.|[()]", rest, re.S):
            depth += {"(": 1, ")": -1}.get(t.group(0), 0)
            if depth == 0:
                break
        else:
            return True
    for m in re.finditer(r"<[A-Za-z]", para):
        quote = ""
        for t in re.finditer(r"[\"'>]", para[m.end():]):
            if quote:
                quote = "" if t.group(0) == quote else quote
            elif t.group(0) == ">":
                break
            else:
                quote = t.group(0)
        else:
            return True
    return False


# parts of a tool definition that the API or Claude Code match on: never changed
_SCHEMA_FIXED = {"type", "required", "pattern", "format", "dependentRequired", "cache_control",
                 "$ref", "$schema", "$id", "$anchor", "$dynamicRef", "$dynamicAnchor"}
_SCHEMA_BY_NAME = {"properties", "patternProperties", "$defs", "definitions", "dependentSchemas"}
_SCHEMA_VALUES = {"enum", "const", "default", "examples", "example", "input_examples"}

# Fields of a request that hold no text of yours, only modes, ids and names the API has to recognise: a table can teach
# airlock the "name" `all`, and `"keep": "[[PERSON_1]]"` is no mode. mcp_servers holds the address and key the API
# itself connects with (Claude Code doesn't send it). Every other field is checked, also one a later Claude Code adds.
_FIXED_FIELDS = {"model", "metadata", "thinking", "cache_control", "tool_choice", "container", "mcp_servers",
                 "service_tier", "speed", "inference_geo", "betas", "anthropic_beta", "anthropic_version"}
# the same inside those other fields, when they hold a single word or a list of them
_FIXED_KEYS = {"type", "id", "typed", "model", "permission_mode", "platform", "visibility"}
_SAFEGUARDS_KEYS = _FIXED_KEYS | {"source", "author", "unknown", "frame_env", "watch_rail"}
_WORD = re.compile(r"[\w.:\[\]-]+\Z")
_UUID = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}\Z", re.I)  # its digits can look like a card number
_PLAIN_KEY = re.compile(r"[\w-]+\Z")
_TOOL = re.compile(r"\w+(?=\(|\Z)")  # Bash(git:*), or the name alone
_MCP_TOOL = re.compile(r"mcp__[\w-]+")
_MAX_PASSES = 20  # how often a request is checked again for what the last check found


def _harness_blocks(text: str) -> list[tuple[int, int]]:
    """Claude Code's own blocks in a message. What you typed after a slash command isn't one."""
    return [m.span() for m in _HARNESS.finditer(text) if m.group(1) != "command-args"]


def _blank(text: str) -> str:
    return re.sub(r"[^\n]", " ", text)  # same length, so positions stay right


def chat_part(text: str) -> str:
    """What the local model reads of a message typed by you or added by Claude Code."""
    return _BOILERPLATE.sub(lambda m: _blank(m.group(0)), text)


def system_part(text: str) -> str:
    """What the local model reads of a system prompt: only the part that comes from your files."""
    m = _YOUR_PART.search(text)
    at = m.start() if m else len(text)
    return _blank(text[:at]) + chat_part(text[at:])


def preview(value: str, typ: str | None = None) -> str:
    """Enough to recognise a value. ASCII only, so it prints on any console (cp1252 showed the ellipsis as junk).

    Never any of a secret: previews end up in the ledger, the dashboard, desktop alerts and the console."""
    if typ in detect.SECRET_TYPES:
        return "..."
    return (value[:2] + "..." + value[-1:] if len(value) > 4 else "...").encode("ascii", "replace").decode()


class Blocked(Exception):
    def __init__(self, reason: str, ctx: "Ctx | None" = None):
        super().__init__(reason)
        self.reason = reason
        self.ctx = ctx  # what was found before the refusal, for the audit log


_LLM_RANK = {"off": 0, "ok": 1, "unsure": 2, "failed": 3}


def _llm_mark(ctx: "Ctx | None", status: str) -> None:
    if ctx is None:
        return
    if _LLM_RANK[status] > _LLM_RANK[ctx.llm_status]:
        ctx.llm_status = status
    if status in ("ok", "unsure"):
        ctx.llm_used = True


class Vault:
    """value <-> placeholder for one session, in memory only."""

    def __init__(self):
        self.by_value: dict[str, str] = {}
        self.by_ph: dict[str, tuple[str, str]] = {}
        self.counters: dict[str, int] = {}
        # placeholders in the conversation that this vault didn't hand out: True when a file or the
        # user wrote them, False when they are left from before a fork or a proxy restart
        self.foreign: dict[str, bool] = {}
        # tool -> placeholders of the values its own definition offers: they may go back to that tool
        self.offered: dict[str, set[str]] = {}
        self.lock = threading.Lock()

    def placeholder(self, value: str, typ: str) -> str:
        with self.lock:
            ph = self.by_value.get(value)
            if ph is None:
                while ph is None or ph in self.foreign:  # an old number must not get a new value
                    self.counters[typ] = self.counters.get(typ, 0) + 1
                    ph = f"[[{typ}_{self.counters[typ]}]]"
                self.by_value[value] = ph
                self.by_ph[ph] = (value, typ)
            return ph

    def note_foreign(self, text: str, literal: bool) -> None:
        if "[[" not in text:
            return
        with self.lock:
            for m in PLACEHOLDER.finditer(text):
                if m.group(0) not in self.by_ph:
                    self.foreign[m.group(0)] = literal or self.foreign.get(m.group(0), False)

    def stands_for_a_value(self, ph: str) -> bool:
        return ph in self.by_ph or self.foreign.get(ph) is False


@dataclass
class Finding:
    value: str
    type: str
    source: str
    owner: str | None
    cross: bool = True  # False for values only seen in the harness's own system prompt


@dataclass
class Ctx:
    identity: str
    vault: Vault = field(default_factory=Vault)
    findings: dict[str, Finding] = field(default_factory=dict)
    texts_for_shingles: list[tuple[str, bool]] = field(default_factory=list)  # text, is it a tool result?
    images_dropped: int = 0
    llm_used: bool = False      # the local model answered for at least part of the request
    llm_status: str = "off"     # off | ok | unsure | failed (worst seen across the request)
    pending_entities: list = field(default_factory=list)
    in_system: bool = False
    side_call: bool = False
    common_texts: list = field(default_factory=list)
    pending_shingles: set = field(default_factory=set)
    done: dict[tuple, str] = field(default_factory=dict)  # each text checked so far, and how it goes out
    late: dict[str, tuple] = field(default_factory=dict)    # recognised only after some of the request was checked
    refused: dict[str, str] = field(default_factory=dict)  # id of a call airlock refused -> its result for the model


class Engine:
    def __init__(self, cfg: Config, home: Path, local_model: detect.LocalModel | None = None,
                 log=osutil.log_line):
        self.cfg = cfg
        self.home = home
        self.vaults: dict[tuple[str, str], Vault] = {}
        # every value masked so far and its type: what one session found is masked in all of them
        self.known: dict[str, str] = {}
        self._session_identity: dict[str, str] = {}
        self._names_reported: set[str] = set()
        self._sessions = threading.Lock()
        self.ledger = Ledger(home)
        self.lm = local_model
        self.log = log
        self._live_seen: set[tuple] = set()
        self.static: dict[str, tuple[str, str, str | None]] = {}
        env_paths = [Path.cwd(), *[Path(p).expanduser() for p in cfg.env_paths]]
        for ident in cfg.identities.values():
            env_paths += [Path(p).expanduser() for p in ident.paths]
            for term in ident.denylist:
                self.static[term] = ("TERM", f"deny:{ident.name}", ident.name)
            for acct in ident.accounts:
                self.static[acct] = ("EMAIL", f"account:{ident.name}", ident.name)
        self._env_lock = threading.Lock()
        self._env_seen: set[tuple[str, str]] = set()
        self._load_env(env_paths)
        self._load_user_lists(cfg.raw)
        self._cfg_mtime = self._mtime()

        # in every identity by nature: your name on your commits, and license texts
        self.yours = {self.ledger.fp(v) for v in osutil.git_author()}
        self.public: set[str] = set()
        for f in (Path(__file__).parent / "common").glob("*.txt"):
            self.public |= self.ledger.shingles(f.read_text(encoding="utf-8"))

    # allow list and custom rules are re-read when the config file changes, so
    # `airlock allow ...` takes effect on the next request without a restart
    def _load_user_lists(self, raw: dict) -> None:
        self.allow = {str(v).strip().casefold() for v in raw.get("allow") or [] if str(v).strip()}
        self.custom = detect.compile_custom_rules(raw.get("custom_rules") or [], set(self.cfg.identities))

    def _mtime(self) -> float | None:
        try:
            return self.cfg.path.stat().st_mtime if self.cfg.path else None
        except OSError:
            return None

    def reload_if_changed(self) -> None:
        m = self._mtime()
        if m is None or m == self._cfg_mtime:
            return
        self._cfg_mtime = m
        try:
            raw = json.loads(self.cfg.path.read_text(encoding="utf-8-sig"))
            self._load_user_lists({"allow": raw.get("allow"), "custom_rules": raw.get("custom_rules")})
            self.cfg.raw["allow"], self.cfg.raw["custom_rules"] = raw.get("allow") or [], raw.get("custom_rules") or []
            self.log("airlock: config changed; reloaded the allow list and custom rules")
        except (OSError, ValueError) as e:  # keep the old lists; a typo must not open the gate
            self.log(f"airlock: config changed but couldn't be used ({e}); keeping the previous lists")

    @property
    def monitor(self) -> bool:
        return self.cfg.raw.get("mode", "enforce") == "monitor"

    def _allowed(self, s: detect.Span) -> bool:
        if not self.allow or s.type in detect.SECRET_TYPES:
            return False
        if s.source.startswith(("deny:", "account:", "custom:", "env")):
            return False
        return s.value.strip().casefold() in self.allow

    def _load_env(self, paths: list[Path]) -> None:
        for value, var in detect.load_env_secrets(paths, self.log).items():
            self.static.setdefault(value, (detect.env_value_type(value, var), "env", None))

    def _load_session_env(self, cwd: str | None, session: str, from_run: bool = False) -> None:
        """The .env files of the folder a session works in, which may not be in the config.

        from_run: `airlock run` named the folder, not the text of a request."""
        if not cwd or (osutil.on_network_share(cwd) and not from_run):  # never reach out to one
            return
        folder = Path(osutil.norm_path(cwd) if osutil.IS_WINDOWS else cwd)
        with self._env_lock:  # the session's other requests wait until the values are known
            if (session, str(folder)) not in self._env_seen:
                if folder.is_absolute():
                    self._load_env([folder])
                self._env_seen.add((session, str(folder)))

    # ------------------------------------------------------------- text level
    def spans(self, text: str, for_model: str = "", ctx: "Ctx | None" = None) -> list[detect.Span]:
        """for_model: the text with what the local model shouldn't read blanked out; "" skips the model."""
        sp = detect.literal_spans(text, {v: (t, "vault", None) for v, t in self.known.copy().items()})
        sp += detect.literal_spans(text, self.static.copy())
        sp += detect.custom_spans(text, self.custom)
        sp += detect.rule_spans(text)
        sp += detect.table_spans(text)
        sp += self._user_echoes(text, sp)
        if for_model.strip() and self.lm is not None:
            try:
                found, unsure = self.lm.scan(for_model)
            except detect.LocalModelError as e:
                _llm_mark(ctx, "failed")
                if self.cfg.fail_closed:
                    raise Blocked(f"{e}. Nothing was sent. {getattr(e, 'hint', '')}".rstrip(), ctx) from e
                self.log(f"airlock: WARNING {e}; continuing with rules only (fail-open)")
            else:
                sp += found
                _llm_mark(ctx, "unsure" if unsure else "ok")
                if unsure and self.cfg.raw.get("on_model_unsure", "allow") == "block":
                    raise Blocked("the local model was unsure whether this holds private details. "
                                  "Nothing was sent. Set on_model_unsure to allow to send it with what was found.",
                                  ctx)
        if self.allow:
            sp = [x for x in sp if not self._allowed(x)]
        return detect.widen(detect.resolve(sp), sp, text)

    @staticmethod
    def _user_echoes(text: str, sp: list[detect.Span]) -> list[detect.Span]:
        """A user name found in a home path, repeated elsewhere in the same text.

        Known values only catch it from the next text on, so Claude Code's project
        slug (C--Users-alex-code-app) in the same system prompt would slip through.
        """
        out: list[detect.Span] = []
        names = {s.value for s in sp if s.type == "USER" and len(s.value) >= 3}
        # the slug also turns spaces and dots into dashes: "Alex Doe" -> "Alex-Doe"
        for form in names | {re.sub(r"[^A-Za-z0-9]", "-", n) for n in names}:
            for m in re.finditer(r"(?<![A-Za-z0-9])" + re.escape(form) + r"(?![A-Za-z0-9])", text):
                out.append(detect.Span(m.start(), m.end(), "USER", m.group(0), "home-user-echo"))
        return out

    def redact(self, text: str, ctx: Ctx, use_llm: bool = False, shingle: bool = False, part=None,
               tool_result: bool = False) -> str:
        """part: chat_part or system_part, to keep Claude Code's own text from the local model.
        tool_result: text from a file, page or command. It can hold made-up tags, so all of it is checked."""
        if not text:
            return text
        # values seen only inside harness blocks (<system-reminder> with the account
        # email, and so on) are boilerplate, like the system prompt: not shared context
        blocks = [] if tool_result else _harness_blocks(text)
        harness = [] if ctx.in_system else blocks
        if shingle:
            ctx.texts_for_shingles.append((text, tool_result))
        if not use_llm or self.lm is None:
            for_model = ""
        elif self.cfg.raw.get("skip_harness_text_in_model", True):
            # Claude Code's own text (system prompt, <system-reminder> blocks) gets the rules, not the slow model
            keep, pos = [], 0
            for a, b in blocks:
                keep += [text[pos:a], " " * (b - a)]
                pos = b
            for_model = "" if part is system_part else "".join(keep) + text[pos:]
        else:  # your part of it too: CLAUDE.md, rules, memory, commits
            for_model = part(text) if part else text
        key = (text, for_model, ctx.in_system, tool_result)
        if key in ctx.done and not detect.literal_spans(text, ctx.late):
            return ctx.done[key]
        spans = self.spans(text, for_model, ctx)
        if not spans:
            ctx.done[key] = text
            return text
        out, pos = [], 0
        for s in spans:
            out.append(text[pos:s.start])
            # a value found before keeps its first type
            typ = self.known.setdefault(s.value, s.type)
            out.append(ctx.vault.placeholder(s.value, typ))
            pos = s.end
            for f in (s, *s.parts):
                if f is not s:
                    typ = self.known.setdefault(f.value, f.type)
                owner = f.owner or (self.static.get(f.value, (None, None, None))[2])
                low = f.value.lower()
                if low not in ctx.findings or (owner and not ctx.findings[low].owner):
                    prev_cross = ctx.findings[low].cross if low in ctx.findings else False
                    ctx.findings[low] = Finding(f.value, typ, f.source, owner, prev_cross)
                if not ctx.in_system and not any(a <= f.start and f.end <= b for a, b in harness):
                    ctx.findings[low].cross = True
        out.append(text[pos:])
        ctx.done[key] = "".join(out)
        return ctx.done[key]

    def rehydrate(self, text: str, vault: Vault, allow_secrets: bool = True, allow_any: bool = True,
                  json_escape: bool = False, before: str | None = None,
                  offered: set[str] | frozenset = frozenset()) -> str:
        """`offered`: placeholders that may be put back even when allow_any is off, unless they are secrets.
        `before`: for text shown to the user, what came before it. Keeps secrets out of links."""
        if "[[" not in text:
            return text

        def sub(m: re.Match) -> str:
            hit = vault.by_ph.get(m.group(0))
            if not hit or not (allow_any or m.group(0) in offered):
                return m.group(0)
            value, typ = hit
            if typ in detect.SECRET_TYPES and (
                    not allow_secrets or (before is not None and in_link(before + text[:m.start()]))):
                return m.group(0)
            return json.dumps(value)[1:-1] if json_escape else value

        return PLACEHOLDER.sub(sub, text)

    def _walk(self, obj, fn):
        if isinstance(obj, str):
            return fn(obj)
        if isinstance(obj, list):
            return [self._walk(x, fn) for x in obj]
        if isinstance(obj, dict):
            return {k: self._walk(v, fn) for k, v in obj.items()}
        return obj

    # ------------------------------------------------------------- identity
    @staticmethod
    def session_of(headers, body: dict) -> str:
        """Claude Code's session id. Subagents and resumed chats have the same one, a fork has its own."""
        sid = headers.get("x-claude-code-session-id")
        if not sid:
            try:
                sid = json.loads(body["metadata"]["user_id"])["session_id"]
            except (KeyError, TypeError, ValueError):
                sid = ""
        return sid if isinstance(sid, str) else ""

    @staticmethod
    def folder_of(body: dict) -> str | None:
        """The folder Claude Code says it works in."""
        system = body.get("system")
        sys_text = system if isinstance(system, str) else " ".join(
            b.get("text", "") for b in (system or []) if isinstance(b, dict))
        m = _CWD.search(sys_text)
        if not m:
            # Claude Code moved the "Primary working directory" line out of
            # the system prompt into a <system-reminder> block in an early
            # user message (seen in the second message on a real run), and
            # newer versions put the environment in a role "system" message,
            # so look through the first few messages and any system message.
            msgs = body.get("messages", [])
            for msg in msgs[:_CWD_SCAN_MESSAGES] + [
                    x for x in msgs[_CWD_SCAN_MESSAGES:] if isinstance(x, dict) and x.get("role") == "system"]:
                if not isinstance(msg, dict):
                    continue
                c = msg.get("content")
                text = c if isinstance(c, str) else " ".join(
                    b.get("text", "") for b in (c or [])
                    if isinstance(b, dict) and b.get("type") == "text")
                m = _CWD.search(text)
                if m:
                    break
        return m.group(1) if m else None

    def identity_for(self, headers, body: dict, session: str = "", folder: "str | None | object" = _FIND) -> str:
        """folder: what folder_of found, if the caller has it already; by default it is looked up here."""
        if folder is _FIND:
            folder = self.folder_of(body)
        h = headers.get("x-airlock-identity")
        if h is not None:
            try:
                return self.cfg.check_identity(h)
            except UnknownIdentity as e:
                raise Blocked(f"{e}. Nothing was sent.") from e
        if folder is None and session in self._session_identity:
            return self._session_identity[session]  # titles and summaries don't name the folder
        name = self.cfg.identity_for_path(folder) or self.cfg.default_identity
        if folder is not None and session:
            self._session_identity[session] = name
        return name

    # ------------------------------------------------------------- requests
    def _block_in(self, b: dict, ctx: Ctx, role: str, in_result: bool = False):
        t = b.get("type")
        if t == "text":
            # a file or web page can contain a made-up <system-reminder>: tool results are read whole
            part = None if in_result else system_part if role == "system" else chat_part
            b["text"] = self.redact(b.get("text", ""), ctx, use_llm=(role != "assistant"), shingle=(role == "user"),
                                    part=part, tool_result=in_result)
        elif t == "tool_result":
            c = b.get("content")
            why = ctx.refused.get(b["tool_use_id"]) if isinstance(b.get("tool_use_id"), str) else None
            if why and b.get("is_error"):  # airlock's own fixed words: nothing in them to mask
                b["content"] = why
            elif isinstance(c, str):
                b["content"] = self.redact(c, ctx, use_llm=True, shingle=True, tool_result=True)
            elif isinstance(c, list):
                b["content"] = [self._block_in(x, ctx, role, in_result=True) for x in c if isinstance(x, dict)]
        elif t in ("tool_use", "server_tool_use"):
            why = refused_result(b) if role == "assistant" and t == "tool_use" else None
            if why and isinstance(b.get("id"), str):
                ctx.refused[b["id"]] = why
            b["input"] = self._walk(b.get("input", {}), lambda s: self.redact(s, ctx))
        elif t in ("image", "document") and not self.cfg.allow_images:
            ctx.images_dropped += 1
            return {"type": "text", "text": f"[airlock: {t} withheld, it can't be checked for private details]"}
        # thinking / redacted_thinking are signed by the API and came from the
        # model, which only ever saw redacted text: leave them untouched.
        return b

    def _tool_in(self, tool: dict, ctx: Ctx) -> dict:
        """Mask one tool definition. An MCP server's can name its customer or your account."""
        offered: set[str] = set()
        names: list[str] = [tool["name"]] if isinstance(tool.get("name"), str) else []

        def value(s: str) -> str:
            out = self.redact(s, ctx)
            if out != s:  # a placeholder that was already there isn't a value the tool knows
                offered.update({m.group(0) for m in PLACEHOLDER.finditer(out)}
                               - {m.group(0) for m in PLACEHOLDER.finditer(s)})
            return out

        def schema(o):
            if isinstance(o, str):
                return self.redact(o, ctx)
            if isinstance(o, list):
                return [schema(x) for x in o]
            if not isinstance(o, dict):
                return o
            out = {}
            for k, v in o.items():
                if k in _SCHEMA_FIXED:
                    out[k] = v
                elif k in _SCHEMA_VALUES:
                    out[k] = self._walk(v, value)
                elif k in _SCHEMA_BY_NAME and isinstance(v, dict):
                    names.extend(v)
                    out[k] = {name: schema(x) for name, x in v.items()}
                else:
                    out[k] = schema(v)
            return out

        out = {k: v if k == "name" else schema({k: v})[k] for k, v in tool.items()}
        if names and names[0] == tool.get("name"):
            ctx.vault.offered[names[0]] = offered
        for name in names:
            self._report_name(name)
        return out

    def _field_in(self, obj, ctx: Ctx, tools: str = "", fixed=_FIXED_KEYS, modes: bool = False):
        """Mask a field other than the prompt, the chat and the tools.

        In auto mode Claude Code adds `safeguards`: your folders, git remotes and permission rules, for the API's
        own check of each command. The same placeholders as in the chat, so that check still sees one folder.
        tools: the names of this request's tools. They leave as they are, so a rule about one must name it too.
        fixed: keys whose value is a mode or an id. modes: every single word in this field is one."""
        if isinstance(obj, str):
            if obj in ("true", "false") or modes and self._is_word(obj):
                return obj
            out, pos = [], 0
            if (m := _TOOL.match(obj)) and f"\n{m.group(0)}\n" in tools:
                out, pos = [m.group(0)], m.end()
            named = [m for m in _MCP_TOOL.finditer(obj, pos) if f"\nmcp__{m.group(0).split('__')[1]}__" in tools]
            private = detect.rule_spans(obj) if named else []
            if private:  # found by the words around it: known by its value once the text is cut up
                self.redact(obj, ctx)
            for m in named:
                if not any(s.start < m.end() and m.start() < s.end for s in private):
                    out += [self.redact(obj[pos:m.start()], ctx), m.group(0)]
                    pos = m.end()
            return "".join(out) + self.redact(obj[pos:], ctx)
        if isinstance(obj, list):
            return [self._field_in(x, ctx, tools, fixed, modes) for x in obj]
        if not isinstance(obj, dict):
            return obj
        out = {}
        for k, v in obj.items():
            name = k
            if not _PLAIN_KEY.match(k) or detect.rule_spans(k):  # a folder, an address or a key
                name = self._field_in(k, ctx, tools)
                while name in out:  # two of them can look the same once masked
                    name += "_"
            else:  # a field's own name, or the name of an MCP server
                self._report_name(k)
            if k in fixed and all(self._is_word(x) for x in (v if isinstance(v, list) else [v])):
                out[name] = v
            else:
                out[name] = self._field_in(v, ctx, tools, fixed, modes and k != "instructions")
        return out

    @staticmethod
    def _is_word(x) -> bool:
        """A single word, as modes and ids are, and not a key or a token."""
        return isinstance(x, str) and bool(_WORD.match(x)) and bool(_UUID.match(x) or not detect.rule_spans(x))

    def _form_in(self, form, ctx: Ctx):
        """The form an answer must have: a schema, like a tool's."""
        if not isinstance(form, dict):
            return self._field_in(form, ctx, modes=True)
        out = self._field_in({k: v for k, v in form.items() if k != "schema"}, ctx, modes=True)
        if "schema" in form:
            out["schema"] = self._tool_in({"input_schema": form["schema"]}, ctx)["input_schema"]
        return out

    def _fields_in(self, body: dict, ctx: Ctx) -> None:
        tools = "".join(f"\n{t['name']}" for t in body.get("tools") or [] if isinstance(t, dict)
                        and isinstance(t.get("name"), str)) + "\n"
        for k, v in body.items():
            if k in _FIXED_FIELDS or k in ("system", "messages", "tools"):
                continue
            if k == "output_config" and isinstance(v, dict):
                body[k] = self._field_in({x: y for x, y in v.items() if x != "format"}, ctx, modes=True)
                if "format" in v:
                    body[k]["format"] = self._form_in(v["format"], ctx)
            elif k == "output_format":
                body[k] = self._form_in(v, ctx)
            elif k == "context_management":  # modes, and what a summary should keep
                body[k] = self._field_in(v, ctx, tools, modes=True)
            else:
                body[k] = self._field_in(v, ctx, tools, _SAFEGUARDS_KEYS if k == "safeguards" else _FIXED_KEYS)

    def _report_name(self, name: str) -> None:
        """A masked name would break the tool, so say that a private one goes out as it is."""
        plain = re.sub(r"[-_.]+", " ", name)
        certain = {v: s for v, s in self.static.copy().items() if s[2] or s[0] in detect.SECRET_TYPES}
        for s in detect.literal_spans(plain, certain) + detect.literal_spans(name, certain):
            if s.value.lower() not in self._names_reported:
                self._names_reported.add(s.value.lower())
                self.log(f"airlock: WARNING the name of a tool or one of its fields contains a private value ({s.type} "
                         f"'{preview(s.value)}'). Names can't be masked, so it is sent: rename the MCP server or turn it off.")

    def filter_request(self, body: dict, headers) -> Ctx:
        self.reload_if_changed()
        session = self.session_of(headers, body)
        folder = self.folder_of(body)
        identity = self.identity_for(headers, body, session, folder)
        # Claude Code's first request (for a title) holds your prompt but doesn't name the folder yet
        self._load_session_env(unquote(headers.get("x-airlock-folder") or "", errors="surrogateescape"), session, True)
        self._load_session_env(folder, session)
        with self._sessions:
            vault = self.vaults.setdefault((identity, session), Vault())
        ctx = Ctx(identity=identity, vault=vault)
        for msg in body.get("messages", []):  # before any number is given out
            self._walk(msg.get("content"), lambda s: vault.note_foreign(s, msg.get("role") != "assistant"))
        self._walk([body.get("system"), body.get("tools")], lambda s: vault.note_foreign(s, True))
        # the other fields only repeat what stands elsewhere, so they don't say who wrote a placeholder
        vault.note_foreign(json.dumps([v for k, v in body.items() if k not in _FIXED_FIELDS
                                       and k not in ("system", "tools", "messages")]), False)
        try:
            return self._filter_request(body, ctx)
        except Blocked as b:
            b.ctx = b.ctx or ctx
            raise

    def _filter_request(self, body: dict, ctx: Ctx) -> Ctx:
        for k, kinds in (("system", (str, list)), ("tools", list)):
            if body.get(k) and not isinstance(body[k], kinds):
                raise Blocked(f"the request's `{k}` has a form airlock can't check. Nothing was sent", ctx)
        # side calls (titles, summaries) have no tools and wrap the chat in harness
        # instructions: they are checked like any call, but their text is never
        # remembered, so harness boilerplate can't look like shared context later
        ctx.side_call = not body.get("tools")
        as_it_came, seen = copy.deepcopy(body), set(self.known.copy())
        self._mask(body, ctx)
        # A name can be recognised late, in a table after the note that mentions it. The next request would mask it
        # in both places, but this one would send the first. So start over until nothing new turns up: only texts
        # that hold a late value are checked again.
        passes = 1
        while new := {v: (t, "vault", None) for v, t in self.known.copy().items() if v not in seen}:
            seen.update(new)
            # other sessions add to the known values all the time: only those that stand in this request matter
            here = {s.value for text in {key[0] for key in ctx.done} for s in detect.literal_spans(text, new)}
            late = {v: new[v] for v in new if v in here}
            if not late:
                break
            passes += 1
            if passes > _MAX_PASSES:  # text made to do this: each find leads to the next
                raise Blocked("this request kept turning up new private values each time it was checked. "
                              "Nothing was sent. A file or page in the chat may be made to do that", ctx)
            ctx.late = late
            ctx.texts_for_shingles, ctx.common_texts, ctx.images_dropped = [], [], 0
            body.clear()
            body.update(copy.deepcopy(as_it_came))
            self._mask(body, ctx)
        if self.cfg.raw.get("placeholder_note", True):
            # without this Claude says "the names are masked" and the user then reads that
            # sentence with the real names put back in. Fixed text, so the prompt cache holds.
            system = body.get("system")
            if isinstance(system, list):
                system.append({"type": "text", "text": PLACEHOLDER_NOTE})
            else:
                body["system"] = f"{system}\n\n{PLACEHOLDER_NOTE}" if system else PLACEHOLDER_NOTE
        return ctx

    def _mask(self, body: dict, ctx: Ctx) -> None:
        system = body.get("system")
        ctx.in_system = True
        # first, so their placeholders have the same numbers in every session and the prompt cache holds.
        # Rules and known values only: the local model would need minutes for them.
        if isinstance(body.get("tools"), list):
            body["tools"] = [self._tool_in(t, ctx) if isinstance(t, dict) else self._field_in(t, ctx)
                             for t in body["tools"]]
        if isinstance(system, str):
            ctx.common_texts.append(system)
            body["system"] = self.redact(system, ctx, use_llm=True, part=system_part)
        elif isinstance(system, list):
            for i, b in enumerate(system):
                if not isinstance(b, dict):
                    system[i] = self._field_in(b, ctx)
                elif isinstance(b.get("text"), str):
                    ctx.common_texts.append(b["text"])
                    b["text"] = self.redact(b["text"], ctx, use_llm=True, part=system_part)
        ctx.in_system = False
        for msg in body.get("messages", []):
            role = msg.get("role", "user")
            c = msg.get("content")
            # newer Claude Code also sends role "system" messages mid-conversation
            # (environment, MCP server notes with account addresses): harness, like `system`
            ctx.in_system = role == "system"
            if ctx.in_system:
                ctx.common_texts += [c] if isinstance(c, str) else [
                    b.get("text", "") for b in (c or []) if isinstance(b, dict) and b.get("type") == "text"]
            if isinstance(c, str):
                msg["content"] = self.redact(c, ctx, use_llm=(role != "assistant"), shingle=(role == "user"),
                                             part=system_part if role == "system" else chat_part)
            elif isinstance(c, list):
                if role == "assistant":  # airlock's own words to the user: the model never wrote them
                    c = [b for b in c if not is_notice(b)] or c
                msg["content"] = [self._block_in(b, ctx, role) for b in c if isinstance(b, dict)]
        # last, so the chat's placeholders keep the numbers they have without these fields
        ctx.in_system = True
        self._fields_in(body, ctx)
        ctx.in_system = False

    # ------------------------------------------------------------- cross-identity
    def check_cross(self, ctx: Ctx, via: str = "claude-code", record: bool = False) -> list[dict]:
        me, hits = ctx.identity, []
        for f in ctx.findings.values():
            if f.type in _NO_CROSS or not f.cross:
                continue
            fp, fix = self.ledger.fp(f.value), None
            if f.owner:  # configured owner (denylist / account) is authoritative
                others = [f.owner] if f.owner != me else []
            else:
                fix = fp[:10]
                others = [] if fp in self.yours or self.ledger.is_allowed(fp) else self.ledger.entity_owners(fp, me)
            for other in others:
                hits.append({"kind": "detail", "from": other, "to": me, "type": f.type, "fp": fp, "id": fix,
                             "detail": f"{f.type} '{preview(f.value, f.type)}' belongs to {other}" + (f" (id {fix})" if fix else "")})
            ctx.pending_entities.append((fp, f.type))
        hs = set()
        for t, tool_result in ctx.texts_for_shingles:
            hs |= self.ledger.shingles(t, tool_result)
        common = set()
        for t in ctx.common_texts:
            common |= self.ledger.shingles(t)
        self.ledger.record_shingles(common, "_common", "system-prompt")
        hs -= common | self.public
        ctx.pending_shingles = hs
        for other, n in self.ledger.shingle_overlap(hs, me).items():
            if n >= self.cfg.shingle_threshold:
                fix = self.ledger.flag_passage(hs, other)
                hits.append({"kind": "context", "from": other, "to": me, "type": "PASSAGE", "fp": f"shingles:{other}",
                             "id": fix, "detail": f"{n} overlapping 8-word passages from {other} (id {fix})"})
        if record:
            self.commit(ctx, via)
        return hits

    def commit(self, ctx: Ctx, via: str) -> None:
        """Remember what this identity has now seen. Skipped for blocked requests."""
        for fp, typ in ctx.pending_entities:
            self.ledger.record_entity(fp, typ, ctx.identity, via)
        if not ctx.side_call:
            self.ledger.record_shingles(ctx.pending_shingles, ctx.identity, via)

    def raise_flags(self, hits: list[dict], via: str) -> str | None:
        """Log and notify. Returns a block reason when policy says block."""
        if not hits:
            return None
        action = self.cfg.on_cross_identity
        label = "monitor" if self.monitor else action
        fresh = []
        for h in hits:
            key = (h["fp"], h["from"], h["to"], via)
            if key in self._live_seen:
                continue
            self._live_seen.add(key)
            fresh.append(h)
            self.ledger.add_event(h["kind"], h["detail"], h["from"], h["to"], via, label)
        if fresh:
            msg = "; ".join(h["detail"] for h in fresh[:4])
            on, off = ("\033[1;33m", "\033[0m") if sys.stderr.isatty() else ("", "")
            self.log(f"{on}airlock: CROSS-CONTAMINATION ({label}) {fresh[0]['from']} -> "
                     f"{fresh[0]['to']} via {via}: {msg}{off}")
            self.notify(f"{fresh[0]['from']} -> {fresh[0]['to']} via {via}", msg)
        if action == "block":
            h = hits[0]
            more = f", and {len(hits) - 1} more" if len(hits) > 1 else ""
            owned = sorted({x["from"] for x in hits if not x["id"]})
            if owned:  # the config says whose it is; an exception would contradict that
                fix = f"or take it out of the denylist or accounts of {', '.join(owned)} if it isn't private to it"
            else:
                fix = f"or, if it belongs in both: airlock allow-crossing {' '.join(dict.fromkeys(x['id'] for x in hits))}"
            return (f"airlock blocked this request: it carries {h['from']} context into your {h['to']} "
                    f"session ({h['detail']}{more}). Nothing was sent. Start a fresh session, {fix}")
        return None

    def notify(self, title: str, body: str) -> None:
        if self.cfg.desktop_notifications:
            osutil.notify(title, body)

    def audit(self, ctx: Ctx, path: str, blocked: str | None, would_block: str | None = None) -> None:
        counts: dict[str, int] = {}
        for f in ctx.findings.values():
            counts[f.type] = counts.get(f.type, 0) + 1
        append_audit(self.home, {
            "ts": time.time(), "path": path, "identity": ctx.identity, "redacted": counts,
            "placeholders": sorted({ctx.vault.by_value[f.value] for f in ctx.findings.values()
                                    if f.value in ctx.vault.by_value}),
            "images_dropped": ctx.images_dropped,
            # true only when the local model checked everything it was given and was sure
            "local_model": ctx.llm_status == "ok", "local_model_status": ctx.llm_status, "blocked": blocked,
            **({"mode": "monitor", "would_block": would_block} if self.monitor else {}),
        })

    def audit_refusal(self, headers, body, path: str, reason: str) -> None:
        """A request refused before there was anything to count. Never holds its text."""
        body = body if isinstance(body, dict) else {}
        try:
            identity = self.identity_for(headers, body, self.session_of(headers, body), self.folder_of(body))
        except Exception:  # an unknown name or a malformed body: that may be why it was refused
            identity = "unknown"
        self.audit(Ctx(identity=identity), path[:200], reason[:500])

    # ------------------------------------------------------------- responses
    def tool_rehydrate_policy(self, tool_name: str | None) -> bool:
        return bool(tool_name) and tool_name in self.cfg.rehydrate_tools

    def tool_input(self, name: str | None, inp, vault: Vault) -> tuple[object, str | None]:
        """Put values back into one whole tool call, or replace it with a refusal and a notice for the user.

        Secrets are never put back, so a file write that still holds a placeholder
        airlock handed out would leave `[[SECRET_1]]` where the real value was. The
        refusal has none of the tool's parameters, so Claude Code rejects the call
        without touching the file, and the model reads the reason.
        """
        ok = self.tool_rehydrate_policy(name)
        out = self._walk(inp, lambda s: self.rehydrate(s, vault, allow_secrets=False, allow_any=ok,
                                                       offered=vault.offered.get(name or "", frozenset())))
        if name not in FILE_WRITE_TOOLS:
            return out, None
        left: set[str] = set()
        self._walk(out, lambda s: left.update(p for p in (m.group(0) for m in PLACEHOLDER.finditer(s))
                                              if vault.stands_for_a_value(p)))
        if not left:
            return out, None
        names = ", ".join(sorted(left))
        self.log(f"airlock: refused {name}: it would have written {names} into a file")
        path = (out.get("file_path") or out.get("notebook_path")) if isinstance(out, dict) else None
        return {"airlock_refused": (
            f"airlock stopped this {name} and the file was not changed. It contains {names}, which stands for "
            "a private value that is never put back into this tool, so the file would have got the placeholder "
            "instead of the real value. Use Edit on other lines and leave any line with that placeholder as it "
            "is, or ask the user to change that line.")}, refusal_notice(name, path, names)

    def rehydrate_message(self, msg: dict, vault: Vault) -> dict:
        seen = ""  # a link can be split over two text blocks
        content = []
        for b in msg.get("content", []) or []:
            content.append(b)
            if b.get("type") == "text":
                text = b.get("text", "")
                b["text"] = self.rehydrate(text, vault, before=seen)
                seen += text
            elif b.get("type") == "tool_use":
                b["input"], notice = self.tool_input(b.get("name"), b.get("input", {}), vault)
                if notice:
                    content.append({"type": "text", "text": notice})
        if content:
            msg["content"] = content
        return msg


class SSERewriter:
    """Puts real values back into a streamed Messages response.

    Placeholders can be split across deltas, so the tail of each block that
    could be the start of a placeholder is held back until the next delta.
    File writes are held back whole: whether one is safe is only known at its end.
    """

    def __init__(self, engine: Engine, vault: Vault):
        self.e = engine
        self.vault = vault
        self.blocks: dict[int, dict] = {}
        self.pending: list[str] = []
        self.added = 0  # notices put between the API's blocks: later blocks move up by as many
        self.moved: dict[int, int] = {}  # by how much each of the API's blocks moved
        self.seen = ""  # all text so far, with placeholders: tells whether a secret would land in a link

    @staticmethod
    def _split(buf: str) -> tuple[str, str]:
        i = buf.rfind("[[")
        if i != -1 and "]]" not in buf[i:] and len(buf) - i < 40:
            return buf[:i], buf[i:]
        if buf.endswith("["):
            return buf[:-1], "["
        return buf, ""

    def _emit(self, st: dict, text: str) -> str:
        if st["kind"] == "text":
            out = self.e.rehydrate(text, self.vault, before=self.seen)
            self.seen += text
            return out
        return self.e.rehydrate(text, self.vault, allow_secrets=False, allow_any=st["ok"], json_escape=True,
                                offered=self.vault.offered.get(st["name"] or "", frozenset()))

    @staticmethod
    def _event(name: str, data: dict) -> bytes:
        return f"event: {name}\ndata: {json.dumps(data, separators=(',', ':'))}\n\n".encode()

    def _delta_event(self, idx: int, st: dict, text: str) -> bytes:
        if st["kind"] == "text":
            d = {"type": "text_delta", "text": text}
        else:
            d = {"type": "input_json_delta", "partial_json": text}
        return self._event("content_block_delta", {"type": "content_block_delta", "index": idx, "delta": d})

    def _notice(self, idx: int, text: str) -> bytes:
        """A whole text block of airlock's own."""
        return (self._event("content_block_start", {"type": "content_block_start", "index": idx,
                                                    "content_block": {"type": "text", "text": ""}})
                + self._event("content_block_delta", {"type": "content_block_delta", "index": idx,
                                                      "delta": {"type": "text_delta", "text": text}})
                + self._event("content_block_stop", {"type": "content_block_stop", "index": idx}))

    def finish(self) -> bytes:
        """At the end of the stream: an event the upstream didn't close with a blank line."""
        return self.feed_line("") if self.pending else b""

    def feed_line(self, line: str) -> bytes:
        """Feed one decoded line (without newline). Returns bytes to send downstream."""
        if line != "":
            self.pending.append(line)
            return b""
        lines, self.pending = self.pending, []
        if not lines:
            return b"\n"
        name, data_lines = None, []
        for ln in lines:
            if ln.startswith("event:"):
                name = ln[6:].strip()
            elif ln.startswith("data:"):
                data_lines.append(ln[5:].lstrip())
        raw = "\n".join(lines).encode() + b"\n\n"
        try:
            data = json.loads("\n".join(data_lines)) if data_lines else None
        except json.JSONDecodeError:
            return raw
        if not isinstance(data, dict):
            return raw
        typ = data.get("type")
        name = name or typ
        at = data.get("index")  # the API's own number for this block; data["index"] is Claude Code's
        if isinstance(at, int):
            if typ == "content_block_start":
                self.moved[at] = self.added
            if self.moved.get(at):
                data["index"] = at + self.moved[at]
                raw = self._event(name, data)
        if typ == "content_block_start":
            cb = data.get("content_block", {})
            kind = {"text": "text", "tool_use": "json"}.get(cb.get("type"))
            if kind:
                self.blocks[at] = {"kind": kind, "buf": "", "name": cb.get("name"),
                                   "hold": kind == "json" and cb.get("name") in FILE_WRITE_TOOLS,
                                   "ok": self.e.tool_rehydrate_policy(cb.get("name"))}
            return raw
        if typ == "content_block_delta":
            st = self.blocks.get(at)
            d = data.get("delta", {})
            field_ = {"text_delta": "text", "input_json_delta": "partial_json"}.get(d.get("type"))
            if st is None or field_ is None:
                return raw
            st["buf"] += d.get(field_, "")
            if st["hold"]:  # keep the connection visibly alive during a long write
                return self._event("ping", {"type": "ping"})
            ready, st["buf"] = self._split(st["buf"])
            if not ready:
                return b""
            d[field_] = self._emit(st, ready)
            return self._event(name, data)
        if typ == "content_block_stop":
            st = self.blocks.pop(at, None)
            out = after = b""
            if st and st["buf"] and st["hold"]:
                try:
                    inp, notice = self.e.tool_input(st["name"], json.loads(st["buf"]), self.vault)
                    whole = json.dumps(inp)
                    if notice:
                        after = self._notice(data["index"] + 1, notice)
                        self.added += 1
                except json.JSONDecodeError:
                    whole = st["buf"]  # cut off mid-call: not a call Claude Code can run
                out = self._delta_event(data["index"], st, whole)
            elif st and st["buf"]:
                out = self._delta_event(data["index"], st, self._emit(st, st["buf"]))
            return out + raw + after
        return raw

"""The filter: redact outbound requests, put values back into responses, flag
cross-identity contamination.

Speaks the Anthropic Messages API (what Claude Code sends through
ANTHROPIC_BASE_URL). The text-level pieces (Engine.redact / rehydrate) are
API-neutral, so an OpenAI-format adapter only needs its own walker.
"""
from __future__ import annotations

import json
import re
import sys
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path

from . import detect, osutil
from .config import Config
from .ledger import _REMINDER as _HARNESS
from .ledger import Ledger, append_audit

PLACEHOLDER = re.compile(r"\[\[([A-Z]+)_(\d+)\]\]")
# the whole rest of the line: Windows paths often contain spaces ("C:\\Users\\Alex Doe\\code")
_CWD_SCAN_MESSAGES = 6
_CWD = re.compile(r"(?:Primary )?[Ww]orking directory:[ \t]*([^\r\n]+?)[ \t\r]*$", re.M)
# types that are expected to repeat across identities on one laptop
_NO_CROSS = {"USER", "IP"}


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
    """value <-> placeholder, in memory only."""

    def __init__(self):
        self.by_value: dict[str, str] = {}
        self.by_ph: dict[str, tuple[str, str]] = {}
        self.counters: dict[str, int] = {}
        self.lock = threading.Lock()

    def placeholder(self, value: str, typ: str) -> str:
        with self.lock:
            ph = self.by_value.get(value)
            if ph is None:
                self.counters[typ] = self.counters.get(typ, 0) + 1
                ph = f"[[{typ}_{self.counters[typ]}]]"
                self.by_value[value] = ph
                self.by_ph[ph] = (value, typ)
            return ph

    def literals(self) -> dict[str, tuple[str, str, str | None]]:
        with self.lock:
            return {v: (self.by_ph[ph][1], "vault", None) for v, ph in self.by_value.items()}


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
    findings: dict[str, Finding] = field(default_factory=dict)
    texts_for_shingles: list[str] = field(default_factory=list)
    images_dropped: int = 0
    llm_used: bool = False      # the local model answered for at least part of the request
    llm_status: str = "off"     # off | ok | unsure | failed (worst seen across the request)
    pending_entities: list = field(default_factory=list)
    in_system: bool = False
    side_call: bool = False
    common_texts: list = field(default_factory=list)
    pending_shingles: set = field(default_factory=set)


class Engine:
    def __init__(self, cfg: Config, home: Path, local_model: detect.LocalModel | None = None,
                 log=lambda m: print(m, file=sys.stderr, flush=True)):
        self.cfg = cfg
        self.home = home
        self.vault = Vault()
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
        for value, var in detect.load_env_secrets(env_paths).items():
            self.static.setdefault(value, ("SECRET", "env", None))
        self._load_user_lists(cfg.raw)
        self._cfg_mtime = self._mtime()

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

    # ------------------------------------------------------------- text level
    def spans(self, text: str, use_llm: bool, ctx: "Ctx | None" = None) -> list[detect.Span]:
        sp = detect.literal_spans(text, self.vault.literals())
        sp += detect.literal_spans(text, self.static)
        sp += detect.custom_spans(text, self.custom)
        sp += detect.rule_spans(text)
        if use_llm and self.lm is not None:
            # harness boilerplate (<system-reminder> etc.) gets the rules, not the slow model
            for_model = _HARNESS.sub(lambda m: " " * len(m.group(0)), text) if self.cfg.raw.get(
                "skip_harness_text_in_model", True) else text
            try:
                found, unsure = self.lm.scan(for_model)
            except detect.LocalModelError as e:
                _llm_mark(ctx, "failed")
                if self.cfg.fail_closed:
                    raise Blocked(f"{e}. Nothing was sent. Start Ollama, or run with --fail-open.", ctx) from e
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
        return detect.resolve(sp)

    def redact(self, text: str, ctx: Ctx | None, use_llm: bool = False, shingle: bool = False) -> str:
        if not text:
            return text
        if shingle and ctx is not None:
            ctx.texts_for_shingles.append(text)
        spans = self.spans(text, use_llm, ctx)
        if not spans:
            return text
        out, pos = [], 0
        for s in spans:
            out.append(text[pos:s.start])
            # vault hits keep their original type and ownership
            typ = self.vault.by_ph[self.vault.by_value[s.value]][1] if s.source == "vault" else s.type
            out.append(self.vault.placeholder(s.value, typ))
            pos = s.end
            if ctx is not None:
                owner = s.owner or (self.static.get(s.value, (None, None, None))[2])
                key = s.value.lower()
                if key not in ctx.findings or (owner and not ctx.findings[key].owner):
                    prev_cross = ctx.findings[key].cross if key in ctx.findings else False
                    ctx.findings[key] = Finding(s.value, typ, s.source, owner, prev_cross)
                if not ctx.in_system:
                    ctx.findings[key].cross = True
        out.append(text[pos:])
        return "".join(out)

    def rehydrate(self, text: str, allow_secrets: bool = True, allow_any: bool = True,
                  json_escape: bool = False) -> str:
        if "[[" not in text:
            return text

        def sub(m: re.Match) -> str:
            hit = self.vault.by_ph.get(m.group(0))
            if not hit or not allow_any:
                return m.group(0)
            value, typ = hit
            if typ in detect.SECRET_TYPES and not allow_secrets:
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
    def identity_for(self, headers, body: dict) -> str:
        h = headers.get("x-airlock-identity")
        if h and h in self.cfg.identities:
            return h
        system = body.get("system")
        sys_text = system if isinstance(system, str) else " ".join(
            b.get("text", "") for b in (system or []) if isinstance(b, dict))
        m = _CWD.search(sys_text)
        if not m:
            # Claude Code moved the "Primary working directory" line out of
            # the system prompt into a <system-reminder> block in an early
            # user message (seen in the second message on a real run), so
            # look through the first few messages, not just the first.
            for msg in body.get("messages", [])[:_CWD_SCAN_MESSAGES]:
                c = msg.get("content")
                text = c if isinstance(c, str) else " ".join(
                    b.get("text", "") for b in (c or [])
                    if isinstance(b, dict) and b.get("type") == "text")
                m = _CWD.search(text)
                if m:
                    break
        by_path = self.cfg.identity_for_path(m.group(1) if m else None)
        return by_path or self.cfg.default_identity

    # ------------------------------------------------------------- requests
    def _block_in(self, b: dict, ctx: Ctx, role: str):
        t = b.get("type")
        if t == "text":
            b["text"] = self.redact(b.get("text", ""), ctx, use_llm=(role == "user"), shingle=(role == "user"))
        elif t == "tool_result":
            c = b.get("content")
            if isinstance(c, str):
                b["content"] = self.redact(c, ctx, use_llm=True, shingle=True)
            elif isinstance(c, list):
                b["content"] = [self._block_in(x, ctx, role) for x in c if isinstance(x, dict)]
        elif t in ("tool_use", "server_tool_use"):
            b["input"] = self._walk(b.get("input", {}), lambda s: self.redact(s, ctx))
        elif t in ("image", "document") and not self.cfg.allow_images:
            ctx.images_dropped += 1
            return {"type": "text", "text": f"[airlock: {t} withheld, it can't be checked for private details]"}
        # thinking / redacted_thinking are signed by the API and came from the
        # model, which only ever saw redacted text: leave them untouched.
        return b

    def filter_request(self, body: dict, headers) -> Ctx:
        self.reload_if_changed()
        ctx = Ctx(identity=self.identity_for(headers, body))
        try:
            return self._filter_request(body, ctx)
        except Blocked as b:
            b.ctx = b.ctx or ctx
            raise

    def _filter_request(self, body: dict, ctx: Ctx) -> Ctx:
        system = body.get("system")
        ctx.in_system = True
        if isinstance(system, str):
            ctx.common_texts.append(system)
            body["system"] = self.redact(system, ctx)
        elif isinstance(system, list):
            for b in system:
                if isinstance(b, dict) and b.get("type") == "text":
                    ctx.common_texts.append(b.get("text", ""))
                    b["text"] = self.redact(b.get("text", ""), ctx)
        ctx.in_system = False
        # side calls (titles, summaries) have no tools and wrap the chat in harness
        # instructions: they are checked like any call, but their text is never
        # remembered, so harness boilerplate can't look like shared context later
        ctx.side_call = not body.get("tools")
        for msg in body.get("messages", []):
            role = msg.get("role", "user")
            c = msg.get("content")
            if isinstance(c, str):
                msg["content"] = self.redact(c, ctx, use_llm=(role == "user"), shingle=(role == "user"))
            elif isinstance(c, list):
                msg["content"] = [self._block_in(b, ctx, role) for b in c if isinstance(b, dict)]
        return ctx

    # ------------------------------------------------------------- cross-identity
    def check_cross(self, ctx: Ctx, via: str = "claude-code", record: bool = False) -> list[dict]:
        me, hits = ctx.identity, []
        for f in ctx.findings.values():
            if f.type in _NO_CROSS or not f.cross:
                continue
            fp = self.ledger.fp(f.value)
            if f.owner:  # configured owner (denylist / account) is authoritative
                others = [f.owner] if f.owner != me else []
            else:
                others = self.ledger.entity_owners(fp, me)
            # ASCII only, so it prints on any console (cp1252 showed the ellipsis as junk)
            preview = (f.value[:2] + "..." + f.value[-1:] if len(f.value) > 4 else "...").encode(
                "ascii", "replace").decode()
            for other in others:
                hits.append({"kind": "detail", "from": other, "to": me, "type": f.type, "fp": fp,
                             "detail": f"{f.type} '{preview}' belongs to {other}"})
            ctx.pending_entities.append((fp, f.type))
        hs = set()
        for t in ctx.texts_for_shingles:
            hs |= self.ledger.shingles(t)
        common = set()
        for t in ctx.common_texts:
            common |= self.ledger.shingles(t)
        self.ledger.record_shingles(common, "_common", "system-prompt")
        hs -= common
        ctx.pending_shingles = hs
        for other, n in self.ledger.shingle_overlap(hs, me).items():
            if n >= self.cfg.shingle_threshold:
                hits.append({"kind": "context", "from": other, "to": me, "type": "PASSAGE", "fp": f"shingles:{other}",
                             "detail": f"{n} overlapping 8-word passages from {other}"})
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
            self.log(f"\033[1;33mairlock: CROSS-CONTAMINATION ({label}) {fresh[0]['from']} -> "
                     f"{fresh[0]['to']} via {via}: {msg}\033[0m")
            self.notify(f"{fresh[0]['from']} -> {fresh[0]['to']} via {via}", msg)
        if action == "block":
            h = hits[0]
            return (f"airlock blocked this request: it carries {h['from']} context into your {h['to']} "
                    f"session ({h['detail']}). Nothing was sent. Start a fresh session, or set "
                    f"on_cross_identity to warn.")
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
            "placeholders": sorted({self.vault.by_value[f.value] for f in ctx.findings.values()
                                    if f.value in self.vault.by_value}),
            "images_dropped": ctx.images_dropped,
            # true only when the local model checked everything it was given and was sure
            "local_model": ctx.llm_status == "ok", "local_model_status": ctx.llm_status, "blocked": blocked,
            **({"mode": "monitor", "would_block": would_block} if self.monitor else {}),
        })

    # ------------------------------------------------------------- responses
    def tool_rehydrate_policy(self, tool_name: str | None) -> bool:
        return bool(tool_name) and tool_name in self.cfg.rehydrate_tools

    def rehydrate_message(self, msg: dict) -> dict:
        for b in msg.get("content", []) or []:
            if b.get("type") == "text":
                b["text"] = self.rehydrate(b.get("text", ""))
            elif b.get("type") == "tool_use":
                ok = self.tool_rehydrate_policy(b.get("name"))
                b["input"] = self._walk(b.get("input", {}),
                                        lambda s: self.rehydrate(s, allow_secrets=False, allow_any=ok))
        return msg


class SSERewriter:
    """Puts real values back into a streamed Messages response.

    Placeholders can be split across deltas, so the tail of each block that
    could be the start of a placeholder is held back until the next delta.
    """

    def __init__(self, engine: Engine):
        self.e = engine
        self.blocks: dict[int, dict] = {}
        self.pending: list[str] = []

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
            return self.e.rehydrate(text)
        return self.e.rehydrate(text, allow_secrets=False, allow_any=st["ok"], json_escape=True)

    @staticmethod
    def _event(name: str, data: dict) -> bytes:
        return f"event: {name}\ndata: {json.dumps(data, separators=(',', ':'))}\n\n".encode()

    def _delta_event(self, idx: int, st: dict, text: str) -> bytes:
        if st["kind"] == "text":
            d = {"type": "text_delta", "text": text}
        else:
            d = {"type": "input_json_delta", "partial_json": text}
        return self._event("content_block_delta", {"type": "content_block_delta", "index": idx, "delta": d})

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
        if typ == "content_block_start":
            cb = data.get("content_block", {})
            kind = {"text": "text", "tool_use": "json"}.get(cb.get("type"))
            if kind:
                self.blocks[data["index"]] = {"kind": kind, "buf": "",
                                              "ok": self.e.tool_rehydrate_policy(cb.get("name"))}
            return raw
        if typ == "content_block_delta":
            st = self.blocks.get(data.get("index"))
            d = data.get("delta", {})
            field_ = {"text_delta": "text", "input_json_delta": "partial_json"}.get(d.get("type"))
            if st is None or field_ is None:
                return raw
            st["buf"] += d.get(field_, "")
            ready, st["buf"] = self._split(st["buf"])
            if not ready:
                return b""
            d[field_] = self._emit(st, ready)
            return self._event(name, data)
        if typ == "content_block_stop":
            st = self.blocks.pop(data.get("index"), None)
            out = b""
            if st and st["buf"]:
                out = self._delta_event(data["index"], st, self._emit(st, st["buf"]))
            return out + raw
        return raw

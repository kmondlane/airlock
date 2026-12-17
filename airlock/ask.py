"""`airlock ask`: the strict version of the idea from Vitalik's "Secure LLMs" post.

The local model reads your question and your private files, writes the
smallest generic question the cloud model needs, you see exactly what will be
sent, and the local model then applies the cloud answer to your real context.
The cloud model never sees the files, not even in masked form.
"""
from __future__ import annotations

import json
import os
import sys
import urllib.request
from pathlib import Path

from .detect import open_model
from .engine import Blocked, Ctx, Engine

_MINIMIZE = """You are a privacy filter on the user's own computer. The user has a QUESTION and some
PRIVATE CONTEXT. Write the smallest self-contained question to ask a cloud AI so that its
answer would help. Rules: no names of people or companies, no emails, numbers, keys, file
paths, or quotes from the context; describe the situation generically (e.g. "a Python
function that calls the Stripe API"). Reply with the question only."""

_APPLY = """You are the user's local assistant. Answer the user's QUESTION using their PRIVATE
CONTEXT and the EXPERT ANSWER (written by a cloud AI that never saw the context). Be concise."""


def _local_chat(engine: Engine, system: str, user: str) -> str:
    lm = engine.lm
    body = json.dumps({"model": lm.model, "temperature": 0,
                       "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}]}).encode()
    req = urllib.request.Request(lm.url, data=body, headers={"Content-Type": "application/json"})
    with open_model(req, lm.timeout) as r:
        return json.loads(r.read())["choices"][0]["message"]["content"].strip()


def _cloud(question: str, upstream: str, model: str) -> str:
    key = os.environ.get("ANTHROPIC_API_KEY")
    if not key:
        sys.exit("airlock ask: set ANTHROPIC_API_KEY in this terminal first. ask calls the API directly; "
                 "nothing has been sent.")
    body = json.dumps({"model": model, "max_tokens": 1500,
                       "messages": [{"role": "user", "content": question}]}).encode()
    req = urllib.request.Request(upstream.rstrip("/") + "/v1/messages", data=body, headers={
        "Content-Type": "application/json", "x-api-key": key, "anthropic-version": "2023-06-01"})
    with urllib.request.urlopen(req, timeout=300) as r:
        msg = json.loads(r.read())
    return "".join(b.get("text", "") for b in msg.get("content", []) if b.get("type") == "text")


def run(engine: Engine, question: str, files: list[str], upstream: str, model: str, yes: bool) -> None:
    if engine.lm is None:
        sys.exit("airlock ask needs the local model (Ollama): it is what writes the small question. Turn on "
                 "local_model in config.json and start Ollama; airlock doctor checks both.")
    context = "\n\n".join(f"--- {f}\n{Path(f).read_text(encoding='utf-8', errors='ignore')}" for f in files)
    try:
        small = _local_chat(engine, _MINIMIZE, f"QUESTION:\n{question}\n\nPRIVATE CONTEXT:\n{context}")
    except Exception as e:
        sys.exit(f"airlock ask: local model failed ({e}); nothing was sent")
    # belt and braces: run the normal filter over the small question too
    ctx = Ctx(identity=engine.cfg.default_identity)
    try:
        outbound = engine.redact(small, ctx, use_llm=True)
    except Blocked as b:
        sys.exit(f"airlock ask: {b.reason}")
    print("\n== Only this leaves your machine ==\n" + outbound + "\n", file=sys.stderr)
    if ctx.findings:
        print(f"(the filter masked {len(ctx.findings)} more value(s) the local model let through)", file=sys.stderr)
    if not yes and input("Send it? [y/N] ").strip().lower() != "y":
        sys.exit("not sent")
    answer = _cloud(outbound, upstream, model)
    final = _local_chat(engine, _APPLY,
                        f"QUESTION:\n{question}\n\nPRIVATE CONTEXT:\n{context}\n\nEXPERT ANSWER:\n{answer}")
    print(engine.rehydrate(final, ctx.vault, before=""))

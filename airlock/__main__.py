"""airlock: keep private details on your machine when you use a cloud coding agent.

  python3 -m airlock serve                      start the proxy (port 8787)
  python3 -m airlock run --identity work -- claude   launch Claude Code through it
  python3 -m airlock scan FILE                  show what would be masked (dry run)
  python3 -m airlock ingest --identity work --source otter FILE...   log notes into the ledger
  python3 -m airlock watch --identity personal --source granola DIR  flag new notes live
  python3 -m airlock ask "QUESTION" FILE...     send only the smallest generic question
  python3 -m airlock allow ID                   let a blocked detail or passage be in every identity
  python3 -m airlock report                     after-the-fact cross-contamination review
"""
from __future__ import annotations

import argparse
import os
import re
import sys
import time
from datetime import datetime
from pathlib import Path

from . import config as cfgmod
from . import detect, osutil
from .engine import Blocked, Ctx, Engine


def _engine(args, need_model: bool) -> Engine:
    cfg = cfgmod.load(args.config)
    if getattr(args, "fail_open", False):
        cfg.raw["fail_closed"] = False
    if getattr(args, "warn", False):
        cfg.raw["on_cross_identity"] = "warn"
    lm = None
    lmc = cfg.local_model
    if need_model and lmc.get("enabled") and not getattr(args, "no_llm", False):
        lm = detect.LocalModel(lmc["url"], lmc["model"], timeout=lmc.get("timeout", 90))
    if getattr(args, "identity", None) is not None:
        try:
            cfg.check_identity(args.identity)
        except cfgmod.UnknownIdentity as e:
            sys.exit(f"airlock: {e}")
    home = cfgmod.HOME
    home.mkdir(parents=True, exist_ok=True, mode=0o700)
    return Engine(cfg, home, lm)


def _read(p: Path) -> str:
    return p.read_text(encoding="utf-8", errors="ignore")


def cmd_serve(args):
    from .proxy import serve
    eng = _engine(args, need_model=True)
    serve(eng, args.host, args.port, args.upstream, cfgmod.proxy_token(cfgmod.HOME), args.dump_dir)


def cmd_run(args):
    from .proxy import preflight
    # keep the user's own headers; ours may be there already when run is used inside a session
    keep, identity = [], args.identity
    for line in os.environ.get("ANTHROPIC_CUSTOM_HEADERS", "").splitlines():
        name, _, value = line.partition(":")
        if name.strip().lower() == "x-airlock-identity" and identity is None:
            identity = value.strip()
        elif line.strip() and not name.strip().lower().startswith("x-airlock-"):
            keep.append(line)
    token = cfgmod.proxy_token(cfgmod.HOME)
    problem = preflight(args.port, token, identity)
    if problem:
        sys.exit(problem)
    keep.append(f"x-airlock-token: {token}")
    if identity is not None:
        keep.append(f"x-airlock-identity: {identity}")
    env = dict(os.environ, ANTHROPIC_BASE_URL=f"http://127.0.0.1:{args.port}",
               ANTHROPIC_CUSTOM_HEADERS="\n".join(keep))
    cmd = args.cmd[1:] if args.cmd and args.cmd[0] == "--" else args.cmd
    sys.exit(osutil.launch(cmd, env))


def cmd_scan(args):
    eng = _engine(args, need_model=not args.no_llm)
    for f in args.files:
        ctx = Ctx(identity=args.identity or eng.cfg.default_identity)
        try:
            out = eng.redact(_read(Path(f)), ctx, use_llm=eng.lm is not None)
        except Blocked as b:
            sys.exit(f"airlock: {b.reason}")
        print(f"===== {f}: {len(ctx.findings)} private values masked =====")
        print(out)


def _ingest_one(eng: Engine, path: Path, identity: str, source: str, use_llm: bool) -> list[dict]:
    ctx = Ctx(identity=identity)
    eng.redact(_read(path), ctx, use_llm=use_llm, shingle=True)
    hits = eng.check_cross(ctx, via=f"{source}:{path.name}", record=True)
    eng.raise_flags(hits, via=f"{source}:{path.name}")
    return hits


def cmd_ingest(args):
    eng = _engine(args, need_model=args.llm)
    eng.cfg.raw["on_cross_identity"] = "warn"
    total = 0
    for f in args.files:
        hits = _ingest_one(eng, Path(f), args.identity, args.source, eng.lm is not None)
        total += len(hits)
        print(f"{f}: {'%d cross-identity flag(s)' % len(hits) if hits else 'clean'}")
    print(f"ingested {len(args.files)} file(s) as {args.identity}; {total} flag(s). See: python3 -m airlock report")


def cmd_watch(args):
    eng = _engine(args, need_model=args.llm)
    eng.cfg.raw["on_cross_identity"] = "warn"
    root, seen = Path(args.dir).expanduser(), {}
    print(f"airlock: watching {root} as {args.identity} ({args.source}); Ctrl-C to stop", file=sys.stderr)
    while True:
        for p in sorted(root.rglob("*")):
            if not p.is_file() or p.suffix.lower() not in {".txt", ".md", ".vtt", ".srt", ".json", ".csv"}:
                continue
            m = p.stat().st_mtime
            if seen.get(p) != m:
                seen[p] = m
                _ingest_one(eng, p, args.identity, args.source, eng.lm is not None)
        time.sleep(args.interval)


def cmd_allow(args):
    eng = _engine(args, need_model=False)
    led = eng.ledger
    if args.list:
        for a in led.allowed():
            size = f", {a['size']} overlapping 8-word passages" if a["kind"] == "passage" else ""
            print(f"  {a['id']}  {a['kind']}{size}, allowed {datetime.fromtimestamp(a['ts']):%Y-%m-%d %H:%M}")
        return
    if not args.what:
        sys.exit("airlock allow: give the id from the block message, the value itself, or --file FILE")
    if args.remove:
        for id_ in args.what:
            if not led.disallow(id_):
                sys.exit(f"airlock allow: {id_} isn't in the list. See: airlock allow --list")
            print(f"{id_}: blocked again when it crosses")
        return
    todo, owners = [], {led.fp(v): owner for v, (_, _, owner) in eng.static.items() if owner}
    for w in args.what:  # check them all before changing anything
        if args.file:
            hs = led.shingles(_read(Path(w)))
            if not hs:
                sys.exit(f"airlock allow: {w} has no passage to allow (fewer than 8 words)")
            todo.append((led.passage_id(hs), "passage", hs))
            continue
        if re.fullmatch(r"p?[0-9a-f]{10}", w):
            owner = next((o for fp, o in owners.items() if fp[:10] == w), None)
            found = led.flagged(w)
            if not found and not owner:
                sys.exit(f"airlock allow: nothing was flagged under {w}")
            kind, hs = found or ("detail", set())
        else:
            kind, hs = "detail", {led.fp(w)}
            owner = owners.get(led.fp(w))
        if owner:
            sys.exit(f"airlock allow: {w} is in the denylist or accounts of {owner}. Take it out there instead.")
        todo.append((w if kind == "passage" else min(hs)[:10], kind, hs))
    for id_, kind, hs in todo:
        led.allow(id_, kind, hs)
        print(f"{id_}: this {kind} may now be in every identity (it is still masked). "
              f"Undo: airlock allow --remove {id_}")


def cmd_report(args):
    eng = _engine(args, need_model=False)
    since = time.time() - args.days * 86400
    ev = eng.ledger.events(since)
    shared = eng.ledger.shared_entities()
    print(f"Cross-identity flags in the last {args.days} day(s): {len(ev)}")
    for e in ev:
        t = datetime.fromtimestamp(e["ts"]).strftime("%m-%d %H:%M")
        print(f"  {t}  {e['from_identity']:>9} -> {e['to_identity']:<9} via {e['via']:<28} "
              f"[{e['action']}] {e['detail']}")
    print(f"\nPrivate details seen under more than one identity: {len(shared)}")
    for s in shared:
        print(f"  {s['type']:<8} id {s['fp'][:10]}  seen in: {s['seen_in']}")
    if not ev and not shared:
        print("  nothing crossed over")


def cmd_ask(args):
    from . import ask
    eng = _engine(args, need_model=True)
    ask.run(eng, args.question, args.files, args.upstream, args.model, args.yes)


def main(argv=None):
    osutil.setup_console()
    p = argparse.ArgumentParser(prog="airlock", description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--config", help="config file (default ~/.airlock/config.json)")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("serve", help="run the proxy")
    s.add_argument("--host", default="127.0.0.1")
    s.add_argument("--port", type=int, default=8787)
    s.add_argument("--upstream", default=os.environ.get("AIRLOCK_UPSTREAM", "https://api.anthropic.com"))
    s.add_argument("--no-llm", action="store_true", help="rules only, no local model")
    s.add_argument("--fail-open", action="store_true", help="if the local model fails, send with rules only")
    s.add_argument("--warn", action="store_true", help="flag cross-identity mixing but don't block")
    s.add_argument("--dump-dir", help="also save each filtered outbound body here (for demos)")
    s.set_defaults(fn=cmd_serve)

    r = sub.add_parser("run", help="launch a command (e.g. claude) through the proxy")
    r.add_argument("--identity")
    r.add_argument("--port", type=int, default=8787)
    r.add_argument("cmd", nargs=argparse.REMAINDER)
    r.set_defaults(fn=cmd_run)

    sc = sub.add_parser("scan", help="show what would be masked in a file")
    sc.add_argument("files", nargs="+")
    sc.add_argument("--identity")
    sc.add_argument("--no-llm", action="store_true")
    sc.set_defaults(fn=cmd_scan)

    for name, fn in (("ingest", cmd_ingest), ("watch", cmd_watch)):
        g = sub.add_parser(name, help=f"{name} notes from another app (note takers, exports)")
        g.add_argument("--identity", required=True)
        g.add_argument("--source", default="notes", help="app name, e.g. otter, granola, fireflies")
        g.add_argument("--llm", action="store_true", help="also use the local model (slower)")
        if name == "ingest":
            g.add_argument("files", nargs="+")
        else:
            g.add_argument("dir")
            g.add_argument("--interval", type=float, default=5)
        g.set_defaults(fn=fn)

    a = sub.add_parser("ask", help="local model sends only the smallest generic question to the cloud")
    a.add_argument("question")
    a.add_argument("files", nargs="*", help="private files the question is about (never sent)")
    a.add_argument("--model", default=os.environ.get("AIRLOCK_ASK_MODEL", "claude-sonnet-5-5"))
    a.add_argument("--upstream", default=os.environ.get("AIRLOCK_UPSTREAM", "https://api.anthropic.com"))
    a.add_argument("--yes", action="store_true", help="don't ask before sending")
    a.set_defaults(fn=cmd_ask)

    al = sub.add_parser("allow", help="let a blocked detail or passage be in every identity")
    al.add_argument("what", nargs="*", help="id from the block message or report, or the value itself")
    al.add_argument("--file", action="store_true", help="WHAT is a file: allow all its text, e.g. a shared policy")
    al.add_argument("--list", action="store_true", help="show what is allowed")
    al.add_argument("--remove", action="store_true", help="take back an exception")
    al.set_defaults(fn=cmd_allow)

    rp = sub.add_parser("report", help="after-the-fact cross-contamination review")
    rp.add_argument("--days", type=float, default=7)
    rp.set_defaults(fn=cmd_report)

    args = p.parse_args(argv)
    args.fn(args)


if __name__ == "__main__":
    main()

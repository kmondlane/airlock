"""airlock: keep private details on your machine when you use a cloud coding agent.

  python3 -m airlock serve                      start the proxy (port 8787)
  python3 -m airlock run --identity work -- claude   launch Claude Code through it
  python3 -m airlock scan FILE                  show what would be masked (dry run)
  python3 -m airlock ingest --identity work --source otter FILE...   log notes into the ledger
  python3 -m airlock watch --identity personal --source granola DIR  flag new notes live
  python3 -m airlock ask "QUESTION" FILE...     send only the smallest generic question
  python3 -m airlock allow-crossing ID          let a blocked detail or passage be in every identity
  python3 -m airlock report                     after-the-fact cross-contamination review
  python3 -m airlock init                       write your config (work and personal folders)
  python3 -m airlock doctor                     check the setup and say how to fix it
  python3 -m airlock dashboard                  local page: requests, blocks and flags
  python3 -m airlock allow "Ada Lovelace"       never mask a value (fix a false positive)
  python3 -m airlock serve --monitor            try it first: log only, send unchanged
"""
from __future__ import annotations

import argparse
import errno
import os
import re
import socket
import sys
import time
from datetime import datetime
from pathlib import Path

from . import __version__
from . import config as cfgmod
from . import detect, osutil
from .engine import Blocked, Ctx, Engine


def _engine(args, need_model: bool) -> Engine:
    cfg = cfgmod.load(args.config)
    if getattr(args, "fail_open", False):
        cfg.raw["fail_closed"] = False
    if getattr(args, "warn", False):
        cfg.raw["on_cross_identity"] = "warn"
    if getattr(args, "monitor", False):
        cfg.raw["mode"] = "monitor"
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
    try:
        return p.read_text(encoding="utf-8", errors="ignore")
    except OSError as e:
        sys.exit(f"airlock: can't read {p}: {_why(e)}")


def _why(e: OSError) -> str:
    if isinstance(e, FileNotFoundError):
        return "there is no such file"
    if isinstance(e, IsADirectoryError):
        return "it is a folder; give the files inside it"
    if isinstance(e, PermissionError):
        return "permission denied"
    return e.strerror or str(e)


def _check_files(files: list[str], folder_hint: str = "") -> None:
    """Fail before doing anything if a file can't be read, so nothing is half done."""
    for f in files:
        p = Path(f)
        if p.is_dir():
            sys.exit(f"airlock: {f} is a folder; give the files inside it{folder_hint}")
        if not p.is_file():
            sys.exit(f"airlock: can't read {f}: there is no such file")


_PORT_BUSY = (errno.EADDRINUSE, 10048)  # 10048: WSAEADDRINUSE on Windows


def _port_busy(port: int) -> str:
    return (f"airlock: port {port} is already in use. If airlock is already running there, you don't need "
            f"another one (airlock doctor --port {port} checks it). Otherwise pick a free port: "
            f"airlock serve --port N, then airlock run --port N.")


def cmd_serve(args):
    from .proxy import serve
    if args.host in ("127.0.0.1", "localhost") and _listening(args.port):
        sys.exit(_port_busy(args.port))
    eng = _engine(args, need_model=True)
    try:
        serve(eng, args.host, args.port, args.upstream, cfgmod.proxy_token(cfgmod.HOME), args.dump_dir)
    except OSError as e:
        if e.errno in _PORT_BUSY or getattr(e, "winerror", None) in _PORT_BUSY:
            sys.exit(_port_busy(args.port))
        raise


def _listening(port: int) -> bool:
    try:
        socket.create_connection(("127.0.0.1", port), timeout=1).close()
        return True
    except OSError:
        return False


# Runs airlock from the folder given as the first argument. `python -m airlock` would look for modules in
# the current folder first, which is whatever project you are in. With -I only that folder and Python's own
# are searched. bin/airlock and bin/airlock.cmd do the same.
_ISOLATED = ("import sys; sys.path.insert(0, sys.argv.pop(1)); "
             "from airlock.__main__ import main; sys.exit(main())")


def _start_proxy(args):
    """Start `airlock serve` for this one session; the caller stops it when the command exits."""
    import subprocess
    cfgmod.HOME.mkdir(parents=True, exist_ok=True, mode=0o700)
    log_path = cfgmod.HOME / "serve.log"
    pkg_parent = str(Path(__file__).resolve().parent.parent)
    cmd = [sys.executable, "-I", "-X", "utf8", "-c", _ISOLATED, pkg_parent] + \
          (["--config", args.config] if args.config else []) + \
          ["serve", "--port", str(args.port)] + (["--monitor"] if getattr(args, "monitor", False) else [])
    with osutil.open_append(log_path) as log:  # shared with every other session's proxy
        proc = subprocess.Popen(cmd, stdout=log, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL)
    deadline = time.time() + 30
    while time.time() < deadline:
        if _listening(args.port):
            print(f"airlock: started the proxy for this session on port {args.port} (log: {log_path})",
                  file=sys.stderr, flush=True)
            return proc
        if proc.poll() is not None:
            break
        time.sleep(0.2)
    proc.kill()
    tail = log_path.read_text(encoding="utf-8", errors="replace")[-1500:]
    sys.exit(f"airlock: the proxy didn't start on port {args.port}.\n{tail}")


def cmd_run(args):
    url = f"http://127.0.0.1:{args.port}"
    started = None
    if not _listening(args.port):
        if args.no_start:
            sys.exit(f"airlock: nothing listening on {url}. Start it first: airlock serve")
        started = _start_proxy(args)
    elif args.monitor:
        print(f"airlock: a proxy is already running on port {args.port}, so --monitor doesn't apply; "
              "it keeps the mode it was started with", file=sys.stderr)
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
    problem, notes = preflight(args.port, token, identity, args.monitor)
    if problem:
        if started:
            started.terminate()
        sys.exit(problem)
    for note in notes:
        print(note, file=sys.stderr, flush=True)
    keep.append(f"x-airlock-token: {token}")
    if identity is not None:
        keep.append(f"x-airlock-identity: {identity}")
    env = dict(os.environ, ANTHROPIC_BASE_URL=url,
               ANTHROPIC_CUSTOM_HEADERS="\n".join(keep))
    cmd = args.cmd[1:] if args.cmd and args.cmd[0] == "--" else args.cmd
    from . import runs
    # so the dashboards know a session needs the proxy; on macOS/Linux the exec keeps this pid
    marker = runs.register(cfgmod.HOME, args.port, identity)
    if not started:
        try:
            rc = osutil.launch(cmd, env)
        finally:
            runs.unregister(marker)
        sys.exit(rc)
    try:  # wait for the command (no exec) so the proxy we started can be stopped afterwards
        rc = osutil.launch(cmd, env, windows=True)
    finally:
        runs.unregister(marker)
        started.terminate()
        try:
            started.wait(5)
        except Exception:  # noqa: BLE001
            started.kill()
    sys.exit(rc)


def cmd_allow(args):
    """Add, remove or list values that airlock never masks."""
    import json
    from .admin import write_config
    path = Path(args.config).expanduser() if args.config else cfgmod.HOME / "config.json"
    raw = json.loads(path.read_text(encoding="utf-8-sig")) if path.exists() else {}
    current = list(raw.get("allow") or [])
    if args.list or not args.values:
        print("\n".join(current) if current else "nothing is on the allow list")
        return 0
    keys = {v.casefold() for v in current}
    if args.remove:
        drop = {v.strip().casefold() for v in args.values}
        new = [v for v in current if v.casefold() not in drop]
        gone = len(current) - len(new)
        print(f"removed {gone} value(s)" if gone else "none of those were on the allow list")
    else:
        new = current + [v.strip() for v in args.values if v.strip() and v.strip().casefold() not in keys]
        print(f"added {len(new) - len(current)} value(s); airlock won't mask them (secrets are always masked)")
    raw["allow"] = new
    write_config(path, raw, force=True)
    print("A running proxy picks this up on its next request.")
    return 0


def cmd_scan(args):
    _check_files(args.files)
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
    _check_files(args.files, " (or keep watching it: airlock watch FOLDER)")
    eng = _engine(args, need_model=args.llm)
    eng.cfg.raw["on_cross_identity"] = "warn"
    total = 0
    for f in args.files:
        hits = _ingest_one(eng, Path(f), args.identity, args.source, eng.lm is not None)
        total += len(hits)
        print(f"{f}: {'%d cross-identity flag(s)' % len(hits) if hits else 'clean'}")
    print(f"ingested {len(args.files)} file(s) as {args.identity}; {total} flag(s). See: airlock report")


def cmd_watch(args):
    root, seen = Path(args.dir).expanduser(), {}
    if not root.is_dir():
        sys.exit(f"airlock watch: {root} isn't a folder. Give the folder your note taker saves its exports to"
                 + (" (for one file, use: airlock ingest FILE)" if root.is_file() else "") + ".")
    eng = _engine(args, need_model=args.llm)
    eng.cfg.raw["on_cross_identity"] = "warn"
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


def cmd_allow_crossing(args):
    eng = _engine(args, need_model=False)
    led = eng.ledger
    if args.list:
        for a in led.allowed():
            size = f", {a['size']} overlapping 8-word passages" if a["kind"] == "passage" else ""
            print(f"  {a['id']}  {a['kind']}{size}, allowed {datetime.fromtimestamp(a['ts']):%Y-%m-%d %H:%M}")
        return
    if not args.what:
        sys.exit("airlock allow-crossing: give the id from the block message, the value itself, or --file FILE")
    if args.remove:
        for id_ in args.what:
            if not led.disallow(id_):
                sys.exit(f"airlock allow-crossing: {id_} isn't in the list. See: airlock allow-crossing --list")
            print(f"{id_}: blocked again when it crosses")
        return
    todo, owners = [], {led.fp(v): owner for v, (_, _, owner) in eng.static.items() if owner}
    for w in args.what:  # check them all before changing anything
        if args.file:
            hs = led.shingles(_read(Path(w)))
            if not hs:
                sys.exit(f"airlock allow-crossing: {w} has no passage to allow (fewer than 8 words)")
            todo.append((led.passage_id(hs), "passage", hs))
            continue
        if re.fullmatch(r"p?[0-9a-f]{10}", w):
            owner = next((o for fp, o in owners.items() if fp[:10] == w), None)
            found = led.flagged(w)
            if not found and not owner:
                sys.exit(f"airlock allow-crossing: nothing was flagged under {w}")
            kind, hs = found or ("detail", set())
        else:
            kind, hs = "detail", {led.fp(w)}
            owner = owners.get(led.fp(w))
        if owner:
            sys.exit(f"airlock allow-crossing: {w} is in the denylist or accounts of {owner}. Take it out there instead.")
        todo.append((w if kind == "passage" else min(hs)[:10], kind, hs))
    for id_, kind, hs in todo:
        led.allow(id_, kind, hs)
        print(f"{id_}: this {kind} may now be in every identity (it is still masked). "
              f"Undo: airlock allow-crossing --remove {id_}")


def cmd_report(args):
    from .dashboard import summarize
    eng = _engine(args, need_model=False)
    since = time.time() - args.days * 86400
    s = summarize(eng.home, args.days)
    print(f"Requests in the last {args.days:g} day(s): {s['requests']} ({s['sent']} sent, {s['blocked']} blocked)")
    mon = s.get("monitor") or {}
    if mon.get("requests"):
        print(f"  monitor mode: {mon['requests']} sent unchanged, {mon['would_block']} would have been blocked")
        for kind, n in mon["would_block_by_kind"].items():
            print(f"    would block, {kind}: {n}")
    for kind, n in s["blocked_by_kind"].items():
        print(f"  blocked, {kind}: {n}")
    if s["masked_by_type"]:
        print("  masked: " + ", ".join(f"{t} {n}" for t, n in s["masked_by_type"].items()))
    if s["local_model_status"]:
        print("  local model: " + ", ".join(f"{k} {n}" for k, n in sorted(s["local_model_status"].items())))
    print()
    ev = eng.ledger.events(since)
    shared = eng.ledger.shared_entities()
    print(f"Crossings in the last {args.days:g} day(s): {len(ev)}")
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
    _check_files(args.files)
    if not os.environ.get("ANTHROPIC_API_KEY"):  # say so before the local model spends a minute on it
        sys.exit("airlock ask: set ANTHROPIC_API_KEY in this terminal first. ask calls the API directly; "
                 "nothing has been sent.")
    eng = _engine(args, need_model=True)
    ask.run(eng, args.question, args.files, args.upstream, args.model, args.yes)


def cmd_init(args):
    from .admin import cmd_init as run
    return run(args)


def cmd_doctor(args):
    from .admin import cmd_doctor as run
    return run(args)


def cmd_dashboard(args):
    from .dashboard import serve
    cfgmod.HOME.mkdir(parents=True, exist_ok=True, mode=0o700)
    serve(cfgmod.HOME, args.port, args.days, args.open, args.proxy_port or None)


def main(argv=None):
    osutil.setup_console()
    p = argparse.ArgumentParser(prog="airlock", description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--config", help="config file (default ~/.airlock/config.json)")
    p.add_argument("--version", action="version", version=f"airlock {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("serve", help="run the proxy")
    s.add_argument("--host", default="127.0.0.1")
    s.add_argument("--port", type=int, default=8787)
    s.add_argument("--upstream", default=os.environ.get("AIRLOCK_UPSTREAM", "https://api.anthropic.com"))
    s.add_argument("--no-llm", action="store_true", help="rules only, no local model")
    s.add_argument("--fail-open", action="store_true", help="if the local model fails, send with rules only")
    s.add_argument("--warn", action="store_true", help="flag cross-identity mixing but don't block")
    s.add_argument("--monitor", action="store_true",
                   help="send requests unchanged and only log what would be masked or blocked")
    s.add_argument("--dump-dir", help="also save each filtered outbound body here (for demos)")
    s.set_defaults(fn=cmd_serve)

    r = sub.add_parser("run", help="launch a command (e.g. claude) through the proxy")
    r.add_argument("--identity")
    r.add_argument("--port", type=int, default=8787)
    r.add_argument("--no-start", action="store_true",
                   help="don't start the proxy if it isn't running; fail instead")
    r.add_argument("--monitor", action="store_true",
                   help="start the proxy in monitor mode (log only, change nothing)")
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

    ac = sub.add_parser("allow-crossing", help="let a blocked detail or passage be in every identity")
    ac.add_argument("what", nargs="*", help="id from the block message or report, or the value itself")
    ac.add_argument("--file", action="store_true", help="WHAT is a file: allow all its text, e.g. a shared policy")
    ac.add_argument("--list", action="store_true", help="show what is allowed")
    ac.add_argument("--remove", action="store_true", help="take back an exception")
    ac.set_defaults(fn=cmd_allow_crossing)

    rp = sub.add_parser("report", help="after-the-fact cross-contamination review")
    rp.add_argument("--days", type=float, default=7)
    rp.set_defaults(fn=cmd_report)

    i = sub.add_parser("init", help="write your config: which folders are work and which are personal")
    i.add_argument("--work-path", action="append", help="a work folder (repeat for more)")
    i.add_argument("--personal-path", action="append", help="a personal folder (repeat for more)")
    i.add_argument("--work-term", action="append", help="a work name that must not reach personal sessions")
    i.add_argument("--personal-term", action="append", help="a personal name that must not reach work sessions")
    i.add_argument("--work-account", action="append", help="a work email address")
    i.add_argument("--personal-account", action="append", help="a personal email address")
    i.add_argument("--default-identity", default="personal", help="identity outside those folders")
    i.add_argument("--model", default="qwen2.5:3b", help="local model name in Ollama")
    i.add_argument("--force", action="store_true", help="replace an existing config (keeps a .bak)")
    i.add_argument("--no-prompt", action="store_true", help="don't ask questions; use only the flags")
    i.add_argument("--port", type=int, default=8787, help="proxy port for the setup check")
    i.set_defaults(fn=cmd_init)

    al = sub.add_parser("allow", help="never mask these values (fix false positives)")
    al.add_argument("values", nargs="*", help="exact values, e.g. \"Ada Lovelace\" or a product name")
    al.add_argument("--remove", action="store_true", help="take the values off the list")
    al.add_argument("--list", action="store_true", help="show the list")
    al.set_defaults(fn=cmd_allow)

    d = sub.add_parser("doctor", help="check the setup and say how to fix what's wrong")
    d.add_argument("--port", type=int, default=8787, help="proxy port to check")
    d.add_argument("--json", action="store_true")
    d.set_defaults(fn=cmd_doctor)

    db = sub.add_parser("dashboard", help="local web page with requests, blocks and cross-identity flags")
    db.add_argument("--port", type=int, default=8788)
    db.add_argument("--days", type=float, default=7)
    db.add_argument("--open", action="store_true", help="open it in your browser")
    db.add_argument("--proxy-port", type=int, default=8787,
                    help="proxy port to check, so the page can say if it isn't running (0: don't check)")
    db.set_defaults(fn=cmd_dashboard)

    args = p.parse_args(argv)
    try:
        rc = args.fn(args)
    except BrokenPipeError:  # output piped into head or similar
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
        rc = 0
    if rc:
        sys.exit(rc)


if __name__ == "__main__":
    main()

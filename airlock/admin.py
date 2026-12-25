"""`airlock init` (write a config) and `airlock doctor` (check that everything works)."""
from __future__ import annotations

import json
import os
import shutil
import socket
import stat
import sys
import urllib.request
from pathlib import Path
from urllib.parse import urlparse

from . import __version__
from . import config as cfgmod
from . import osutil

OK, WARN, FAIL = "ok", "warn", "fail"
_MARK = {OK: "[ ok ]", WARN: "[warn]", FAIL: "[FAIL]"}


# ------------------------------------------------------------------ init
def _ask(prompt: str, default: str = "") -> str:
    shown = f" [{default}]" if default else ""
    try:
        got = input(f"{prompt}{shown}: ").strip()
    except EOFError:
        return default
    return got or default


def _split(answer: str) -> list[str]:
    return [x.strip() for x in answer.split(",") if x.strip()]


def build_config(work_paths, personal_paths, work_terms, personal_terms, work_accounts,
                 personal_accounts, default_identity="personal", model="qwen2.5:3b",
                 url="http://127.0.0.1:11434/v1/chat/completions") -> dict:
    """The config `init` writes: only what differs from the defaults, so upgrades pick up new defaults."""
    def norm(paths):
        return [str(Path(p).expanduser().resolve()) for p in paths]

    return {
        "default_identity": default_identity,
        "identities": {
            "work": {"paths": norm(work_paths), "denylist": list(work_terms), "accounts": list(work_accounts)},
            "personal": {"paths": norm(personal_paths), "denylist": list(personal_terms),
                         "accounts": list(personal_accounts)},
        },
        "local_model": {"enabled": True, "url": url, "model": model, "timeout": 90},
    }


def write_config(path: Path, data: dict, force: bool) -> Path | None:
    """Write the config with owner-only permissions. Returns the backup path if one was made."""
    backup = None
    if path.exists():
        if not force:
            raise FileExistsError(path)
        backup = path.with_name(path.name + ".bak")
        shutil.copy2(path, backup)
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    try:
        os.chmod(tmp, 0o600)
    except OSError:
        pass
    os.replace(tmp, path)
    return backup


def cmd_init(args) -> int:
    path = Path(args.config).expanduser() if args.config else cfgmod.HOME / "config.json"
    if path.exists() and not args.force:
        print(f"airlock: {path} already exists. Edit it, or run `airlock init --force` to replace it "
              "(the old one is kept as config.json.bak).", file=sys.stderr)
        return 1
    interactive = sys.stdin.isatty() and not args.no_prompt
    wp, pp = list(args.work_path or []), list(args.personal_path or [])
    wt, pt = list(args.work_term or []), list(args.personal_term or [])
    wa, pa = list(args.work_account or []), list(args.personal_account or [])
    default, model = args.default_identity, args.model
    if interactive:
        print("airlock setup. Press Enter to skip a question; you can edit the file later.\n")
        wp = wp or _split(_ask("Folders that are WORK (comma separated)"))
        pp = pp or _split(_ask("Folders that are PERSONAL (comma separated)"))
        wt = wt or _split(_ask("Work names that must never show up in personal sessions "
                               "(company, clients, code names)"))
        wa = wa or _split(_ask("Your work email addresses"))
        pa = pa or _split(_ask("Your personal email addresses"))
        default = _ask("Identity for sessions outside those folders (work/personal)", default)
        model = _ask("Local model in Ollama", model)
    if default not in ("work", "personal"):
        print("airlock: --default-identity must be work or personal", file=sys.stderr)
        return 2
    missing = [p for p in wp + pp if not Path(p).expanduser().exists()]
    data = build_config(wp, pp, wt, pt, wa, pa, default, model)
    backup = write_config(path, data, args.force)
    print(f"Wrote {path}" + (f" (old one saved as {backup.name})" if backup else ""))
    for m in missing:
        print(f"  note: {m} doesn't exist yet")
    print("\nChecking your setup:\n")
    # The config is written, so init itself succeeded. The checks are advice:
    # a busy port or a model that isn't pulled yet shouldn't make init "fail".
    run_doctor(str(path), port=getattr(args, "port", 8787))
    return 0


# ------------------------------------------------------------------ doctor
def _ollama_base(url: str) -> str:
    u = urlparse(url)
    return f"{u.scheme}://{u.netloc}"


def _get_json(url: str, timeout: float = 3.0):
    with urllib.request.urlopen(url, timeout=timeout) as r:
        return json.loads(r.read())


def check_python() -> tuple[str, str]:
    v = sys.version_info
    if v < (3, 10):
        return FAIL, f"Python {v.major}.{v.minor}; airlock needs 3.10 or newer"
    return OK, f"Python {v.major}.{v.minor}.{v.micro}"


def check_config(config_path: str | None):
    path = Path(config_path).expanduser() if config_path else cfgmod.HOME / "config.json"
    if not path.exists():
        return [(WARN, f"no config at {path}; using defaults. Run `airlock init` to set up work and personal")], None
    try:
        cfg = cfgmod.load(str(path))
    except (ValueError, SystemExit) as e:
        return [(FAIL, f"{path} can't be read: {e}")], None
    out = [(OK, f"config {path}")]
    for name, ident in cfg.identities.items():
        bits = f"{len(ident.paths)} folder(s), {len(ident.denylist)} term(s), {len(ident.accounts)} account(s)"
        gone = [p for p in ident.paths if not Path(p).exists()]
        if gone:
            out.append((WARN, f"identity {name}: {bits}; missing folder(s): {', '.join(gone)}"))
        else:
            out.append((OK, f"identity {name}: {bits}"))
    if not any(i.paths for i in cfg.identities.values()):
        out.append((WARN, "no folders are tagged work or personal, so every session counts as "
                          f"{cfg.default_identity}. Add folders with `airlock init --force`"))
    rules, allow = cfg.raw.get("custom_rules") or [], cfg.raw.get("allow") or []
    if rules or allow:
        out.append((OK, f"{len(rules)} custom rule(s), {len(allow)} value(s) on the allow list"))
    if cfg.raw.get("mode") == "monitor":
        out.append((WARN, "monitor mode: requests go out unchanged and nothing is masked. "
                          "Set \"mode\": \"enforce\" in the config when you're ready"))
    if os.name == "posix":
        mode = path.stat().st_mode
        if mode & (stat.S_IRWXG | stat.S_IRWXO):
            out.append((WARN, f"{path} is readable by other users; fix with: chmod 600 {path}"))
    return out, cfg


def check_home() -> tuple[str, str]:
    home = cfgmod.HOME
    try:
        home.mkdir(parents=True, exist_ok=True, mode=0o700)
        probe = home / ".doctor-probe"
        probe.write_text("x")
        probe.unlink()
    except OSError as e:
        return FAIL, f"can't write to {home}: {e}"
    return OK, f"data folder {home}"


def check_secrets() -> list[tuple[str, str]]:
    """The key and the token, if airlock has made them already: a damaged one stops every start."""
    from .ledger import _key
    out = []
    for name, read in (("key", _key), ("token", cfgmod.proxy_token)):
        f = cfgmod.HOME / name
        try:
            if f.exists():
                read(cfgmod.HOME)
        except SystemExit as e:
            out.append((FAIL, str(e).removeprefix("airlock: ")))
        except OSError as e:
            out.append((FAIL, f"can't read {f}: {e.strerror or e}"))
    return out


def check_model(cfg, rules_only: bool = False) -> list[tuple[str, str]]:
    lm = (cfg.local_model if cfg else cfgmod.DEFAULT_CONFIG["local_model"])
    if rules_only or not lm.get("enabled"):
        return [(WARN, f"rules only, the local model is off. {cfgmod.RULES_ONLY}")]
    without = "To go without it, use `airlock run --rules-only`, which doesn't look for names"
    base, want = _ollama_base(lm["url"]), lm["model"]
    try:
        tags = _get_json(base + "/api/tags")
    except Exception as e:  # noqa: BLE001 - any failure means the same fix
        fail_closed = cfg.fail_closed if cfg else True
        what = "every request will be refused" if fail_closed else "requests go out with rules only"
        return [(FAIL, f"local model server not reachable at {base} ({type(e).__name__}); {what}. "
                       f"Start Ollama (`ollama serve` or the Ollama app), then `ollama pull {want}`. {without}")]
    names = {m.get("name", "") for m in tags.get("models", [])} | {m.get("model", "") for m in tags.get("models", [])}
    if want in names or f"{want}:latest" in names:
        return [(OK, f"local model {want} at {base}")]
    return [(FAIL, f"Ollama is running but {want} isn't pulled. Run: ollama pull {want}. {without}")]


def check_proxy(port: int) -> tuple[str, str]:
    try:
        socket.create_connection(("127.0.0.1", port), timeout=1).close()
    except OSError:
        return WARN, f"proxy not running on port {port}. Start it with: airlock serve"
    try:
        info = _get_json(f"http://127.0.0.1:{port}/airlock/health")
    except Exception:  # noqa: BLE001
        return FAIL, (f"port {port} is in use by something that isn't airlock {__version__} "
                      f"(an older airlock proxy counts; restart it with `airlock serve`), "
                      "or pick another port with --port")
    if info.get("app") != "airlock":
        return FAIL, f"something else is using port {port}; stop it or pick another port with --port"
    mode = "fail closed" if info.get("fail_closed") else "FAIL OPEN"
    if info.get("mode") == "monitor":
        return WARN, (f"proxy {info.get('version')} running on port {port} in MONITOR mode: "
                      "nothing is masked, only logged")
    if not info.get("local_model"):
        return WARN, (f"proxy {info.get('version')} running on port {port} with RULES ONLY ({mode}): "
                      "names and other personal details aren't looked for")
    return OK, f"proxy {info.get('version')} running on port {port} ({info['local_model']}, {mode})"


def check_claude() -> tuple[str, str]:
    found = osutil.find_program("claude")
    if found:
        return OK, f"Claude Code found ({found})"
    return WARN, "Claude Code (`claude`) isn't on PATH; install it before `airlock run -- claude`"


def check_routes(port: int) -> list[tuple[str, str]]:
    from .routes import find
    try:
        cwd = os.getcwd()
    except OSError:
        cwd = None
    env = dict(os.environ)
    sure = find(env, cwd, port)
    # what only `airlock run -- claude` itself is kept from
    rest = [p for p in find(env, cwd, port, pinned=False) if p not in sure]
    return [(FAIL, p) for p in sure] + [(WARN, f"if another program starts Claude Code: {p}") for p in rest] or [
        (OK, "nothing in this terminal or in Claude Code's settings takes a session started here past airlock")]


def run_doctor(config_path: str | None, port: int = 8787, as_json: bool = False, rules_only: bool = False) -> int:
    results: list[tuple[str, str]] = [(OK, f"airlock {__version__}"), check_python(), check_home()]
    results += check_secrets()
    cfg_results, cfg = check_config(config_path)
    results += cfg_results
    results += check_model(cfg, rules_only)
    results.append(check_proxy(port))
    results.append(check_claude())
    results += check_routes(port)
    failed = any(s == FAIL for s, _ in results)
    if as_json:
        print(json.dumps({"ok": not failed, "checks": [{"status": s, "message": m} for s, m in results]}, indent=2))
    else:
        for s, m in results:
            print(f"{_MARK[s]} {m}")
        print("\nReady." if not failed else "\nFix the [FAIL] lines above, then run `airlock doctor` again.")
    return 1 if failed else 0


def cmd_doctor(args) -> int:
    return run_doctor(args.config, args.port, args.json, args.rules_only)

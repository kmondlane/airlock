"""Keeps a session on the one road that airlock guards.

`airlock run` points Claude Code at the proxy with ANTHROPIC_BASE_URL. Claude Code has other settings that
decide where its requests go, and most of them win over that one: a switch to another provider, an address in
a settings file (which it reads again while it runs), or a web proxy that also gets what is meant for this
computer. Three things hold a session here:

  find()   what already sends Claude Code elsewhere. `run` then stops and `doctor` says so.
  pin()    the same settings, given to Claude Code with --settings. Those win over the user's, the project's
           and the shell's, also when one of those files changes later. Only an organization's managed
           settings win over them, so find() reads those too.
  watch()  says so when a session ends and the proxy never saw a request from it, whatever the cause.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import sys
import time
from pathlib import Path
from urllib.parse import urlparse

from . import osutil, runs

# each makes Claude Code talk to that provider's own address, whatever ANTHROPIC_BASE_URL says
PROVIDERS = {
    "CLAUDE_CODE_USE_BEDROCK": "Amazon Bedrock",
    "CLAUDE_CODE_USE_MANTLE": "Amazon Bedrock",
    "CLAUDE_CODE_USE_ANTHROPIC_AWS": "Claude on AWS",
    "CLAUDE_CODE_USE_VERTEX": "Google Cloud",
    "CLAUDE_CODE_USE_ANTHROPIC_GOOGLE_CLOUD": "Claude on Google Cloud",
    "CLAUDE_CODE_USE_FOUNDRY": "Microsoft Foundry",
}
WEB_PROXIES = ("HTTPS_PROXY", "HTTP_PROXY", "ALL_PROXY")
HERE = ("127.0.0.1", "localhost")
# /feedback and the "may we look at this session?" question send the conversation as it is on this computer,
# with the real values, and not to the address the other requests go to
NO_FEEDBACK = {"DISABLE_FEEDBACK_COMMAND": "1", "DISABLE_BUG_COMMAND": "1", "CLAUDE_CODE_DISABLE_FEEDBACK_SURVEY": "1"}

# `claude WORD ...`: these take no --settings before them (WORD would become the question)
SUBCOMMANDS = {"accept-program", "agents", "attach", "auth", "auto-mode", "daemon", "doctor", "gateway",
               "import", "install", "kill", "logs", "mcp", "plugin", "plugins", "purge",
               "remote-control", "respawn", "rm", "setup-token", "stop", "ultrareview", "update", "upgrade"}
# these hand the work to a Claude that doesn't run in this session
ELSEWHERE = {
    "--cloud": "starts the session on Anthropic's computers",
    "--remote": "starts the session on Anthropic's computers",
    "--environment": "starts the session on another computer",
    "--desktop": "opens the session in the Claude desktop app",
}


class WentElsewhere(Exception):
    """This session wouldn't go through airlock; says why and what to do."""


def _on(value) -> bool:
    return str(value if value is not None else "").strip().lower() not in ("", "0", "false", "no", "off")


def _is_proxy(url: str, port: int) -> bool:
    try:
        u = urlparse(url.strip())
        return u.scheme == "http" and u.hostname in HERE and u.port == port
    except ValueError:
        return False


def _text(path: Path) -> str:
    raw = path.read_bytes()  # Claude Code also reads UTF-16, which `>` writes in Windows PowerShell
    # and it doesn't mind a byte that isn't UTF-8, so neither may we: the file still counts
    if raw[:2] in (b"\xff\xfe", b"\xfe\xff"):
        return raw[:len(raw) & ~1].decode("utf-16", "replace")
    return raw.decode("utf-8-sig", "replace")


def _load(path: Path) -> dict | None:
    """A settings file, or None when there is none or Claude Code couldn't use it either."""
    try:
        data = json.loads(_text(path))
    except (OSError, ValueError):
        return None
    return data if isinstance(data, dict) else None


def _env_of(settings: dict) -> dict[str, str]:
    env = settings.get("env")
    if not isinstance(env, dict):
        return {}
    # Windows doesn't tell anthropic_base_url from ANTHROPIC_BASE_URL
    return {str(k).upper() if osutil.IS_WINDOWS else str(k): "" if v is None else str(v) for k, v in env.items()}


def managed_folder() -> Path:
    if sys.platform == "win32":
        return Path(os.environ.get("ProgramFiles", r"C:\Program Files")) / "ClaudeCode"
    if sys.platform == "darwin":
        return Path("/Library/Application Support/ClaudeCode")
    return Path("/etc/claude-code")


def _policies() -> list[tuple[str, dict]]:
    """Managed settings that aren't files: a Windows policy or a macOS configuration profile."""
    out = []
    if sys.platform == "win32":
        import winreg
        for name, root in (("HKLM", winreg.HKEY_LOCAL_MACHINE), ("HKCU", winreg.HKEY_CURRENT_USER)):
            try:
                with winreg.OpenKey(root, r"SOFTWARE\Policies\ClaudeCode") as key:
                    data = json.loads(winreg.QueryValueEx(key, "Settings")[0])
            except (OSError, ValueError, TypeError):
                continue
            if isinstance(data, dict):
                out.append((rf"the Windows policy {name}\SOFTWARE\Policies\ClaudeCode", data))
    elif sys.platform == "darwin":
        import getpass
        import plistlib
        top = Path("/Library/Managed Preferences")
        try:
            folders = [top / getpass.getuser(), top]
        except (OSError, KeyError, ImportError):
            folders = [top]
        for f in (d / "com.anthropic.claudecode.plist" for d in folders):
            try:
                data = plistlib.loads(f.read_bytes())
            except Exception:  # noqa: BLE001 - none there, or not one we can read
                continue
            if isinstance(data, dict):
                out.append((str(f), data))
    return out


def _files(env: dict, cwd: str | None) -> list[tuple[str, dict, bool]]:
    """(where, settings, managed) for every place Claude Code takes `env` from."""
    managed = managed_folder()
    try:
        extra = sorted((managed / "managed-settings.d").glob("*.json"))
    except OSError:
        extra = []
    out = [(str(f), s, True) for f in (managed / "managed-settings.json", *extra)
           if not f.name.startswith(".") and (s := _load(f)) is not None]
    out += [(where, s, True) for where, s in _policies()]
    own = env.get("CLAUDE_CONFIG_DIR")
    folder = Path(own) if own else Path.home() / ".claude"
    files = [folder / "settings.json", (folder if own else Path.home()) / ".claude.json",
             folder / ".config.json"]
    if cwd:
        files += [Path(cwd) / ".claude" / "settings.json", Path(cwd) / ".claude" / "settings.local.json"]
    return out + [(str(f), s, False) for f in files if (s := _load(f)) is not None]


def _elsewhere(values: dict[str, str], where: str, port: int, shell: bool = False) -> list[str]:
    """What in these environment variables takes Claude Code past airlock."""
    out = []
    in_ = "is set in this terminal" if shell else f"is set in {where}"
    for name, provider in PROVIDERS.items():
        if _on(values.get(name)):
            out.append(f"{name} {in_}, so Claude Code would talk to {provider} and not to airlock. airlock only covers "
                       f"the Anthropic API: {'unset it' if shell else 'take it out of there'} to use airlock")
    if values.get("ANTHROPIC_UNIX_SOCKET", "").strip():
        out.append(f"ANTHROPIC_UNIX_SOCKET {in_}, so Claude Code would use that and not airlock: "
                   f"{'unset it' if shell else 'take it out of there'} to use airlock")
    # the shell's own ANTHROPIC_BASE_URL is no problem: `run` replaces it
    url = values.get("ANTHROPIC_BASE_URL", "").strip()
    if url and not shell and not _is_proxy(url, port):
        out.append(f"ANTHROPIC_BASE_URL {in_}, so Claude Code would send everything to that address and not to airlock. "
                   "Take it out of there. If it is a gateway you have to use, set AIRLOCK_UPSTREAM to that address in "
                   "this terminal instead, and airlock sends the masked requests there")
    headers = values.get("ANTHROPIC_CUSTOM_HEADERS", "")
    if headers.strip() and not shell and "x-airlock-token" not in headers.lower():
        out.append(f"ANTHROPIC_CUSTOM_HEADERS {in_} and would replace the headers airlock gives this session, so airlock "
                   "would refuse every request. Take it out of there and set it in this terminal: airlock adds its own to those")
    return out


def _exceptions(*values: str) -> list[str]:
    return list(dict.fromkeys(p for v in values for p in re.split(r"[,\s]+", v or "") if p))


def _any_case(values: dict[str, str], name: str) -> str:
    return values.get(name) or values.get(name.lower()) or ""


def find(env: dict, cwd: str | None, port: int, given: dict | None = None, pinned: bool = True) -> list[str]:
    """Everything that would take a Claude Code started here past airlock.

    given: its own --settings. pinned: whether it also gets airlock's (see pin).
    """
    out = _elsewhere(env, "", port, shell=True)
    files = _files(env, cwd)
    if given is not None:
        files.append(("the --settings you gave", given, False))
    web_proxy = any(_any_case(v, n) for v in (env, *(_env_of(s) for _, s, _ in files)) for n in WEB_PROXIES)
    for where, settings, managed in files:
        values = _env_of(settings)
        out += _elsewhere(values, where, port)
        # `run` sets both in the environment, and there the lower-case one counts
        no = [v for n in (("NO_PROXY", "no_proxy") if managed or osutil.IS_WINDOWS else ("no_proxy",))
              if (v := values.get(n)) is not None]
        if (managed or not pinned) and web_proxy and any(not {"127.0.0.1", "*"} & set(_exceptions(v)) for v in no):
            out.append(f"NO_PROXY in {where} doesn't list 127.0.0.1, so what Claude Code sends to airlock would first go, "
                       "unmasked, to your web proxy. " + ("Whoever manages that file can add 127.0.0.1" if managed else
                                                          "Add 127.0.0.1 to it"))
    return out


def _program(word: str) -> str:
    return re.sub(r"\.(exe|cmd|bat|ps1)$", "", re.split(r"[\\/]", word)[-1].lower())


def claude_args(cmd: list[str]) -> int | None:
    """Where Claude Code's own arguments start in cmd, or None if something else is started."""
    if cmd and _program(cmd[0]) == "claude":
        return 1
    if cmd and _program(cmd[0]) in ("npx", "bunx"):
        i = 1
        while cmd[i:i + 1] in (["-y"], ["--yes"], ["--bun"]):
            i += 1
        if cmd[i:i + 1] and re.fullmatch(r"claude|@anthropic-ai/claude-code(@[\w.-]+)?", cmd[i]):
            return i + 1
    return None


def _take_settings(args: list[str]) -> tuple[list[str], str | None]:
    """The arguments without --settings, and its value (Claude Code goes by the last one)."""
    rest, value, i = [], None, 0
    while i < len(args):
        a = args[i]
        if a == "--":
            return rest + args[i:], value
        if a == "--settings" and i + 1 < len(args):
            value = args[i + 1]
            i += 2
            continue
        if a.startswith("--settings="):
            value = a.split("=", 1)[1]
        else:
            rest.append(a)
        i += 1
    return rest, value


def _no_json(name: str):
    raise ValueError(f"{name} is not JSON")


def _given(value: str, cwd: str | None) -> dict:
    try:
        text = value if value.lstrip().startswith("{") else (  # as Claude Code tells them apart
            _text(Path(cwd or ".") / Path(value).expanduser()))
        data = json.loads(text, parse_constant=_no_json)
        json.dumps(data, allow_nan=False)  # 1e999 can be read, but not written again
        # Claude Code drops the whole file for a wrong type in it, and airlock's part with it
        if isinstance(data, dict) and all(isinstance(data.get(k, {}), dict) for k in ("env", "permissions")):
            return data
    except (OSError, ValueError, RuntimeError):  # RuntimeError: a "~someone" who isn't there
        pass
    raise WentElsewhere("the --settings you gave can't be read as Claude Code settings, so airlock can't check where it sends Claude Code")


def pin(cmd: list[str], env: dict, cwd: str | None, port: int, home: Path) -> tuple[list[str], dict]:
    """The command and environment that keep Claude Code on the proxy. Raises WentElsewhere if they can't."""
    at = claude_args(cmd)
    claude = at is not None
    start, args = (cmd[:at], cmd[at:]) if claude else (cmd[:1], cmd[1:])
    sub = args[0] if claude and args[:1] and args[0] in SUBCOMMANDS else None  # after --settings it is no subcommand
    args, value = _take_settings(args) if claude else (args, None)
    given = _given(value, cwd) if value is not None else None
    if claude:
        options = args[:args.index("--")] if "--" in args else args
        for a in options:
            if (name := a.split("=", 1)[0]) in ELSEWHERE:
                raise WentElsewhere(f"{name} {ELSEWHERE[name]}, where airlock can't filter anything")
        # `claude --model opus attach x` works too, whatever else is there
        opens = "attach" if sub in (None, "attach") and "attach" in options else "agents" if (
            sub in (None, "agents") and "agents" in options and not {"--json", "-p", "--print"} & set(options)) else None
        if opens:
            raise WentElsewhere(f"`claude {opens}` opens sessions that Claude Code's own background service runs. airlock "
                                "can't tell where those send their requests")
    pinned = claude and sub is None
    problems = find(env, cwd, port, given, pinned)
    if problems:
        raise WentElsewhere(problems[0])
    # a web proxy must not get what is meant for this computer: that is the text before airlock masked it
    keep = _exceptions(*(v.get(n, "") for v in (env, *(_env_of(s) for _, s, _ in _files(env, cwd)), _env_of(given or {}))
                         for n in ("NO_PROXY", "no_proxy")))
    no_proxy = "*" if "*" in keep else ",".join(dict.fromkeys([*keep, *HERE]))
    direct = {"NO_PROXY": no_proxy} if osutil.IS_WINDOWS else {"NO_PROXY": no_proxy, "no_proxy": no_proxy}
    env = {**env, **direct, **NO_FEEDBACK}
    if not pinned:
        return cmd, env
    settings = dict(given or {})
    held = {"ANTHROPIC_BASE_URL": f"http://127.0.0.1:{port}", "ANTHROPIC_UNIX_SOCKET": "",
            **{name: "" for name in PROVIDERS}, "NO_PROXY": no_proxy, "no_proxy": no_proxy, **NO_FEEDBACK}
    own = settings.get("env") or {}
    settings["env"] = {**{k: v for k, v in own.items() if k.upper() not in held}, **held}
    return [*start, "--settings", str(_settings_file(settings, home)), *args], env


def _settings_file(settings: dict, home: Path) -> Path:
    """Named after what is in it, so sessions share it and none changes another's. Yours may be in it: owner only."""
    data = json.dumps(settings, indent=1, sort_keys=True).encode()
    path = home.resolve() / "claude-settings" / f"{hashlib.sha256(data).hexdigest()[:16]}.json"
    try:
        if osutil.shared_secret(path, lambda: data, lambda b: b == data) is None:
            raise WentElsewhere(f"{path} was changed. Delete it and try again")
    except OSError as e:
        raise WentElsewhere(f"can't write {path}, which keeps Claude Code on airlock: {e.strerror or e}") from None
    return path


NOT_HELD = ("airlock: note: this command isn't Claude Code itself, so airlock can't hold a Claude Code that it starts to the "
            "proxy if its configuration changes meanwhile, or in another folder. `airlock run -- claude` can.")
NOTHING_CAME = ("airlock: nothing from this session came through airlock. That is as it should be if you asked nothing. If "
                "Claude did answer you, those requests went another way, unmasked: `airlock doctor` in this folder looks "
                "for the cause.")


def asks_something(cmd: list[str], env: dict, cwd: str | None) -> bool:
    """Whether this command is a Claude Code session of which no request at all would be worth a word."""
    at = claude_args(cmd)
    if at is None:
        return any(re.search(r"(^|[\s/\\;&|])claude(\.exe|\.cmd)?(\s|$)", c) for c in cmd)
    args = cmd[at:]
    if args[:1] and args[0] in SUBCOMMANDS or {"-v", "--version", "-h", "--help", "--bg", "--background"} & set(args):
        return False
    # headers in a settings file (a set-up by hand) replace the ones that say which session a request is from
    return not any(_env_of(s).get("ANTHROPIC_CUSTOM_HEADERS", "").strip() for _, s, _ in _files(env, cwd))


def watch(home: Path) -> None:
    """On macOS/Linux `run` becomes the command, so a small process of its own waits for the end.

    It goes away at the session's first request, which is nearly always seconds later.
    """
    pid = os.getpid()
    runs.saw_request(home, pid, forget=True)  # of an earlier process with this id
    if osutil.IS_WINDOWS:
        return  # there `run` stays, and looks itself
    if os.fork():
        return
    try:
        null = os.open(os.devnull, os.O_RDWR)
        os.dup2(null, 0)
        os.dup2(null, 1)  # whoever reads the session's output must see it end
        os.setsid()  # Ctrl-C is for the session
        while os.getppid() == pid:
            if runs.saw_request(home, pid):
                os._exit(0)
            time.sleep(0.2)
        ended(home, pid)
    finally:
        os._exit(0)


def ended(home: Path, pid: int) -> None:
    if not runs.saw_request(home, pid):
        os.write(2, (NOTHING_CAME + "\n").encode())
    runs.saw_request(home, pid, forget=True)

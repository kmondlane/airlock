"""Config: identities (work, personal, ...), the local model, and policies."""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
from dataclasses import asdict, dataclass, field
from pathlib import Path
from urllib.parse import urlparse

from . import osutil
from .osutil import norm_path, on_network_share, path_within

HOME = Path(os.environ.get("AIRLOCK_HOME", "~/.airlock")).expanduser()

# what it means that the local model doesn't take part: the same words at the start, in doctor and on the dashboard
RULES_ONLY = ("airlock looks for keys, passwords, emails, .env values and the names you listed. It doesn't look for other "
              "names of people or companies, street addresses or other personal details, so those can go out")

DEFAULT_CONFIG = {
    "default_identity": "personal",
    "identities": {
        "work": {"paths": [], "denylist": [], "accounts": []},
        "personal": {"paths": [], "denylist": [], "accounts": []},
    },
    "local_model": {
        "enabled": True,
        "url": "http://127.0.0.1:11434/v1/chat/completions",
        "model": "qwen2.5:3b",
        "timeout": 90,
    },
    # strict: block the request when the local model fails
    "fail_closed": True,
    # allow | block : what to do when the local model answers but says it is unsure.
    # Small models say "unsure" about plain requests, so by default the request goes out
    # with everything the rules and the model did find masked, and the audit log says so.
    "on_model_unsure": "allow",
    # block | warn : what to do when one identity's private details show up in another
    "on_cross_identity": "block",
    # image and PDF blocks can't be scanned as text: drop them unless allowed
    "allow_images": False,
    # tools whose inputs may get real (non-secret) values put back; everything else
    # keeps the placeholders. Secrets are never put back into tool calls.
    "rehydrate_tools": ["Read", "Edit", "MultiEdit", "Write", "NotebookEdit", "Glob", "Grep"],
    # extra .env files or folders to read secret values from
    "env_paths": [],
    # 8-word overlap blocks needed before a passage counts as shared context
    "shingle_threshold": 5,
    "desktop_notifications": True,
    # enforce: mask and block as configured. monitor: requests go out unchanged and
    # the audit log, report and dashboard show what airlock would have masked or blocked.
    "mode": "enforce",
    # values that are never masked (false positives: a public name, a product, a library).
    # Never applies to secrets, or to your own denylist and account entries.
    "allow": [],
    # your own patterns, e.g. {"name": "ticket", "pattern": "ACME-[0-9]+", "identity": "work"}.
    # type (capital letters, default CUSTOM) names the placeholder; type SECRET also keeps
    # the value out of tool calls. identity marks the value as that identity's, so it is
    # flagged if it shows up in another one.
    "custom_rules": [],
}


@dataclass
class Identity:
    name: str
    paths: list[str] = field(default_factory=list)
    denylist: list[str] = field(default_factory=list)
    accounts: list[str] = field(default_factory=list)


class UnknownIdentity(ValueError):
    pass


@dataclass
class Config:
    raw: dict
    identities: dict[str, Identity]
    path: Path | None = None

    def __getattr__(self, item):
        try:
            return self.raw[item]
        except KeyError:
            raise AttributeError(item) from None

    def check_identity(self, name: str) -> str:
        """A mistyped identity must stop, not quietly count as the default one."""
        if name not in self.identities:
            raise UnknownIdentity(f"there is no identity {name!r}. Configured: {', '.join(sorted(self.identities))}")
        return name

    def identity_for_path(self, cwd: str | None) -> str | None:
        if not cwd:
            return None
        # Config paths are stored resolved, so try the folder as sent and as
        # resolved on this machine (symlinks such as macOS /var -> /private/var,
        # or Windows 8.3 short names like RUNNER~1).
        # A network share is only compared as text: the folder's name comes from the request.
        cands = [cwd]
        try:
            real = cwd if on_network_share(cwd) else str(Path(cwd).expanduser().resolve())
            if real != cwd:
                cands.append(real)
        except (OSError, RuntimeError, ValueError):
            pass
        best, best_len = None, -1
        for ident in self.identities.values():
            for p in ident.paths:
                if any(path_within(c, p) for c in cands) and len(norm_path(p)) > best_len:
                    best, best_len = ident.name, len(norm_path(p))
        return best


def proxy_token(home: Path) -> str:
    """Shared by `serve` and `run`: shows that a request comes from a session airlock started.

    One per airlock home and kept between runs, so restarting the proxy doesn't cut off open sessions.
    """
    f = home / "token"
    token = osutil.shared_secret(f, lambda: secrets.token_hex(32).encode(), lambda b: len(b.strip()) >= 32)
    if token is None:
        raise SystemExit(f"airlock: {f} is damaged. Delete it, then restart airlock and your sessions.")
    return token.decode("ascii", errors="replace").strip()


def upstream() -> str:
    return os.environ.get("AIRLOCK_UPSTREAM", "https://api.anthropic.com")


def settings_id(cfg: Config, home: Path, api: str, local_model: bool) -> str:
    """A short name for everything that decides how a proxy filters and where it sends the result.

    Equal for `run` and a proxy only if the proxy treats the session as `run` was told to. The allow
    list and custom rules are left out: a running proxy re-reads those from the same file. Keyed,
    because a session carries it in its environment and the denylist is part of it.
    """
    from . import __version__
    from .ledger import _key
    what = {**{k: v for k, v in cfg.raw.items() if k not in ("allow", "custom_rules")},
            "identities": {n: asdict(i) for n, i in cfg.identities.items()},
            "path": str(cfg.path.resolve()) if cfg.path else None,
            "upstream": api.rstrip("/"), "local_model_on": local_model, "version": __version__}
    return hmac.new(_key(home), json.dumps(what, sort_keys=True, default=str).encode(), hashlib.sha256).hexdigest()[:32]


def _merge(base: dict, extra: dict) -> dict:
    out = dict(base)
    for k, v in extra.items():
        out[k] = _merge(out[k], v) if isinstance(v, dict) and isinstance(out.get(k), dict) and k != "identities" else v
    return out


def load(path: str | None = None) -> Config:
    p = Path(path).expanduser() if path else HOME / "config.json"
    raw = dict(DEFAULT_CONFIG)
    user: dict = {}
    if p.exists():
        user = json.loads(p.read_text(encoding="utf-8-sig"))
        raw = _merge(DEFAULT_CONFIG, user)
    idents = {}
    for name, spec in raw["identities"].items():
        ident = Identity(name, **{k: v for k, v in spec.items() if k in ("paths", "denylist", "accounts")})
        # relative paths are taken from the folder you start airlock in
        ident.paths = [str(Path(x).expanduser().resolve()) for x in ident.paths]
        idents[name] = ident
    if raw["default_identity"] not in idents and "default_identity" not in user:
        # the built-in default needs no setup: it is an identity with no folders or lists of its own
        idents[raw["default_identity"]] = Identity(raw["default_identity"])
    if raw["default_identity"] not in idents:  # a name you wrote that isn't configured: likely a typo
        raise SystemExit(f"airlock: default_identity is {raw['default_identity']!r}, which is not one of the "
                         f"configured identities ({', '.join(sorted(idents)) or 'none'}). Fix it in {p}.")
    raw["env_paths"] = [str(Path(x).expanduser().resolve()) for x in raw.get("env_paths", [])]
    if raw.get("mode", "enforce") not in ("enforce", "monitor"):
        raise SystemExit(f"airlock: mode must be enforce or monitor, not {raw.get('mode')!r} ({p})")
    from .detect import compile_custom_rules
    try:
        compile_custom_rules(raw.get("custom_rules") or [], set(idents))
    except ValueError as e:
        raise SystemExit(f"airlock: {e} ({p})") from None
    lm = raw["local_model"]
    host = urlparse(lm["url"]).hostname or ""
    if lm.get("enabled") and host not in ("127.0.0.1", "localhost", "::1") and not lm.get("allow_remote"):
        raise SystemExit(f"airlock: local_model.url points at {host!r}, which is not this machine. "
                         "Set local_model.allow_remote only if you really mean it.")
    return Config(raw=raw, identities=idents, path=p if p.exists() else None)

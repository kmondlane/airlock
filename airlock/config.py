"""Config: identities (work, personal, ...), the local model, and policies."""
from __future__ import annotations

import json
import os
import secrets
import time
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlparse

from .osutil import norm_path, path_within

HOME = Path(os.environ.get("AIRLOCK_HOME", "~/.airlock")).expanduser()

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
    # strict: block the request when the local model fails or is unsure
    "fail_closed": True,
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
        best, best_len = None, -1
        for ident in self.identities.values():
            for p in ident.paths:
                if path_within(cwd, p) and len(norm_path(p)) > best_len:
                    best, best_len = ident.name, len(norm_path(p))
        return best


def proxy_token(home: Path) -> str:
    """Shared by `serve` and `run`: shows that a request comes from a session airlock started.

    One per airlock home and kept between runs, so restarting the proxy doesn't cut off open sessions.
    """
    home.mkdir(parents=True, exist_ok=True, mode=0o700)
    f = home / "token"
    try:
        with os.fdopen(os.open(f, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w") as out:
            out.write(secrets.token_hex(32))
    except FileExistsError:
        pass
    for _ in range(20):  # another airlock may be writing it right now
        token = f.read_text(encoding="ascii", errors="replace").strip()
        if len(token) >= 32:
            return token
        time.sleep(0.05)
    raise SystemExit(f"airlock: {f} is damaged. Delete it, then restart airlock and your sessions.")


def _merge(base: dict, extra: dict) -> dict:
    out = dict(base)
    for k, v in extra.items():
        out[k] = _merge(out[k], v) if isinstance(v, dict) and isinstance(out.get(k), dict) and k != "identities" else v
    return out


def load(path: str | None = None) -> Config:
    p = Path(path).expanduser() if path else HOME / "config.json"
    raw = dict(DEFAULT_CONFIG)
    if p.exists():
        raw = _merge(DEFAULT_CONFIG, json.loads(p.read_text(encoding="utf-8-sig")))
    idents = {}
    for name, spec in raw["identities"].items():
        ident = Identity(name, **{k: v for k, v in spec.items() if k in ("paths", "denylist", "accounts")})
        # relative paths are taken from the folder you start airlock in
        ident.paths = [str(Path(x).expanduser().resolve()) for x in ident.paths]
        idents[name] = ident
    if raw["default_identity"] not in idents:
        raise SystemExit(f"airlock: default_identity is {raw['default_identity']!r}, which is not one of the "
                         f"configured identities ({', '.join(sorted(idents)) or 'none'}). Fix it in {p}.")
    raw["env_paths"] = [str(Path(x).expanduser().resolve()) for x in raw.get("env_paths", [])]
    lm = raw["local_model"]
    host = urlparse(lm["url"]).hostname or ""
    if lm.get("enabled") and host not in ("127.0.0.1", "localhost", "::1") and not lm.get("allow_remote"):
        raise SystemExit(f"airlock: local_model.url points at {host!r}, which is not this machine. "
                         "Set local_model.allow_remote only if you really mean it.")
    return Config(raw=raw, identities=idents, path=p if p.exists() else None)

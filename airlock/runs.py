"""Which `airlock run` sessions are open, so the dashboards can tell "the proxy is down and a
session needs it" from "the proxy is down because nothing is running".

`airlock run` writes ~/.airlock/runs/<pid>.json while its command runs. On macOS and Linux run
execs the command, so the file keeps that pid (now Claude Code's) and run can't remove it: a file
whose process is gone is simply skipped, and pruned (also by the proxy, when it stops). A process id
the system has since given to another program makes a closed session look open; the dashboards then
warn as they did before these files existed, which is the safe side to be wrong on.
"""
from __future__ import annotations

import json
import os
import re
import sys
import threading
import time
from pathlib import Path


def pid_alive(pid: int) -> bool:
    if not isinstance(pid, int) or pid <= 0:
        return False
    if sys.platform == "win32":
        # os.kill(pid, 0) would end the process on Windows: ask for its exit code instead.
        # Only "no such process" counts as gone; any other failure keeps the session open,
        # because pruning a live session's file would hide that it needs the proxy.
        import ctypes
        from ctypes import wintypes
        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        k32.OpenProcess.restype = wintypes.HANDLE
        k32.OpenProcess.argtypes = (wintypes.DWORD, wintypes.BOOL, wintypes.DWORD)
        k32.GetExitCodeProcess.argtypes = (wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD))
        k32.CloseHandle.argtypes = (wintypes.HANDLE,)
        h = k32.OpenProcess(0x1000, False, pid)  # PROCESS_QUERY_LIMITED_INFORMATION
        if not h:
            return ctypes.get_last_error() != 87  # ERROR_INVALID_PARAMETER: no process has this id
        try:
            code = wintypes.DWORD()
            if not k32.GetExitCodeProcess(h, ctypes.byref(code)):
                return True
            return code.value == 259  # STILL_ACTIVE
        finally:
            k32.CloseHandle(h)
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OSError:
        return False
    return True


def register(home: Path, port: int, identity: str | None) -> Path | None:
    """Note this session as open. Never stops `run`: the dashboards just know less without it."""
    try:
        d = home / "runs"
        d.mkdir(parents=True, exist_ok=True, mode=0o700)
        f = d / f"{os.getpid()}.json"
        f.write_text(json.dumps({"pid": os.getpid(), "port": port, "identity": identity,
                                 "started": time.time()}), encoding="utf-8")
        return f
    except OSError:
        return None


def unregister(f: Path | None) -> None:
    if f is not None:
        try:
            f.unlink()
        except OSError:
            pass


def open_runs(home: Path, port: int | None = None) -> list[dict]:
    """Sessions whose process is still there, on `port` if given. Removes files of ended ones."""
    out = []
    d = home / "runs"
    try:
        files = sorted(d.glob("*.json"))
    except OSError:
        return out
    for f in files:
        try:
            r = json.loads(f.read_text(encoding="utf-8"))
            pid = int(r["pid"])
        except (OSError, ValueError, KeyError, TypeError):
            continue  # being written, or not ours: leave it
        if not pid_alive(pid):
            unregister(f)
            continue
        if port is None or r.get("port") == port:
            out.append(r)
    return out


def _seen(home: Path, pid: int) -> Path:
    return home / "runs" / f"{pid}.seen"


def note_request(home: Path, pid: str | None) -> None:
    """The proxy, at a session's request: `run` warns when a session ends without one."""
    if not re.fullmatch("[1-9][0-9]{0,8}", pid or "") or saw_request(home, int(pid)):
        return
    try:
        _seen(home, int(pid)).touch()
        for old in (home / "runs").glob("*.seen"):  # of sessions long gone; `run` may still look at a new one
            if time.time() - old.stat().st_mtime > 60 and not pid_alive(int(old.stem)):
                old.unlink()
    except (OSError, ValueError):
        pass


def saw_request(home: Path, pid: int, forget: bool = False) -> bool:
    f = _seen(home, pid)
    if forget:
        unregister(f)
        return False
    return f.exists()


class Sessions:
    """The open sessions a proxy that `airlock run` started is for, by process id.

    The proxy belongs to all of them, not to the one that started it: it stops when none is left.
    Whether one is left and whether another may still come in are decided under one lock, so a
    session is never let in by a proxy that is about to stop.
    """

    def __init__(self, first: int):
        self._pids = {first}
        self._lock = threading.Lock()
        self._over = False

    def add(self, pid: str | None) -> bool:
        """Count this session in. False if the proxy is stopping, or this is no process id."""
        if not re.fullmatch("[1-9][0-9]{0,8}", pid or ""):
            return False
        with self._lock:
            if not self._over:
                self._pids.add(int(pid))
            return not self._over

    def over(self) -> bool:
        with self._lock:
            self._pids = {p for p in self._pids if pid_alive(p)}
            self._over = self._over or not self._pids
            return self._over

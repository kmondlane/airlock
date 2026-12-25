"""Things that differ between macOS, Linux and Windows.

Kept in one place so the rest of airlock doesn't branch on the platform.
"""
from __future__ import annotations

import os
import re
import secrets
import shutil
import subprocess
import sys
import time
from pathlib import Path
from typing import Callable

IS_WINDOWS = os.name == "nt"

_GITBASH_DRIVE = re.compile(r"^/([a-zA-Z])(/|$)")
_DRIVE = re.compile(r"^[a-zA-Z]:")


def norm_path(p: str, windows: bool | None = None) -> str:
    """A comparable form of a path: forward slashes, no trailing slash, and on
    Windows-style paths a lower-case drive and case-insensitive text.

    Handles C:\\Users\\me\\code, C:/Users/me/code, /c/Users/me/code (Git Bash)
    and doubled backslashes from JSON-escaped text.
    """
    if not p:
        return ""
    p = os.path.expanduser(p.strip().strip("\"'"))
    p = re.sub(r"\\+", "/", p)
    if windows is None:
        windows = IS_WINDOWS or bool(_DRIVE.match(p))
    if windows:
        m = _GITBASH_DRIVE.match(p)
        if m:
            p = f"{m.group(1)}:/{p[m.end():]}"
    p = re.sub(r"/+", "/", p)
    if len(p) > 1 and not re.fullmatch(r"[a-zA-Z]:/", p):
        p = p.rstrip("/")
    return p.casefold() if windows or _DRIVE.match(p) else p


def path_within(child: str, parent: str) -> bool:
    # if either side is a Windows path (C:\..., C:/..., or Git Bash /c/...), treat both as Windows
    raw = [re.sub(r"\\+", "/", x or "") for x in (child, parent)]
    windows = IS_WINDOWS or any(_DRIVE.match(x) for x in raw)
    c, p = norm_path(child, windows), norm_path(parent, windows)
    if not c or not p:
        return False
    return c == p or c.startswith(p.rstrip("/") + "/")


def _create_whole(path: Path, data: bytes) -> None:
    """Put an owner-only file at `path` with all of `data` in it, unless there is one already.

    The bytes go to a file of their own first, which then takes the name in one step that fails
    if the name is taken. So nobody sees a half-written file, and the first process wins.
    """
    tmp = path.with_name(f".{path.name}.{os.getpid()}.{secrets.token_hex(4)}")
    try:
        with os.fdopen(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        try:
            # a Windows rename refuses to replace a file; elsewhere it would, but a link doesn't
            (os.rename if IS_WINDOWS else os.link)(tmp, path)
        except FileExistsError:
            pass
        except OSError:
            if IS_WINDOWS:
                raise
            # a disk without links (exFAT, some network drives): readers wait for the bytes instead
            try:
                with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as f:
                    f.write(data)
            except FileExistsError:
                pass
    finally:
        try:
            tmp.unlink()
        except OSError:  # it became `path`, or Windows won't let go of it: it was never used
            pass


def shared_secret(path: Path, new: Callable[[], bytes], whole: Callable[[bytes], bool]) -> bytes | None:
    """The bytes every airlock process shares through `path`, made with `new()` on the first start.

    Never replaces a file that is there. None if it stays unlike what `whole` expects.
    """
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    for last in [False] * 40 + [True]:
        try:
            data = path.read_bytes()
            if whole(data):
                return data
        except FileNotFoundError:
            try:
                _create_whole(path, new())
                continue
            except PermissionError:  # as below
                if last or not IS_WINDOWS:
                    raise
        except PermissionError:
            # Windows, for the moment another process (or a virus scanner) holds the file
            if last or not IS_WINDOWS:
                raise
        if not last:
            time.sleep(0.05)
    return None


def open_append(path: Path):
    """Open a file several processes add to at once: each write lands whole, after all the others.

    On macOS and Linux that is what "a" means, and a child given the file keeps it. On Windows "a"
    is only a habit of the C library in the process that opened the file: it moves to the end, then
    writes there, so two processes can pick the same spot. A child given the file as its output
    doesn't even do that. It writes on from where the file ended when it was opened, over whatever
    others have added since. Opened with the right to append and not to write, Windows itself puts
    every write at the end, in the child too.
    """
    if not IS_WINDOWS:
        return open(path, "ab")
    import ctypes
    import msvcrt
    from ctypes import wintypes
    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    k32.CreateFileW.restype = wintypes.HANDLE
    k32.CreateFileW.argtypes = (wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, wintypes.LPVOID,
                                wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE)
    # FILE_APPEND_DATA | SYNCHRONIZE; others may read and write; OPEN_ALWAYS; FILE_ATTRIBUTE_NORMAL
    h = k32.CreateFileW(str(path), 0x0004 | 0x00100000, 0x1 | 0x2, None, 4, 0x80, None)
    if h == wintypes.HANDLE(-1).value:
        e = ctypes.WinError(ctypes.get_last_error())
        e.filename = str(path)
        raise e
    return os.fdopen(msvcrt.open_osfhandle(h, os.O_APPEND), "ab")


def detached() -> dict:
    """Popen options for a process that must outlive the one that starts it.

    With a terminal of its own (on Windows a console without a window), so closing the terminal
    it was started from, or Ctrl-C there, doesn't end it.
    """
    if IS_WINDOWS:
        return {"creationflags": subprocess.CREATE_NO_WINDOW | subprocess.CREATE_NEW_PROCESS_GROUP}
    return {"start_new_session": True}


def log_line(text: str) -> None:
    """One line to stderr in one write, so lines from other threads and processes can't get inside it."""
    print(text + "\n", end="", file=sys.stderr, flush=True)


def find_program(name: str, windows: bool | None = None) -> str | None:
    """The full path of a program on your PATH, or None.

    On Windows shutil.which and CreateProcess both look in the current folder first. That is the
    project you are in, and a claude.cmd or git.exe in it isn't the one you installed. A name with
    a folder in it (.\\tool) is used as you typed it.
    """
    windows = IS_WINDOWS if windows is None else windows
    if not windows or os.path.dirname(name):
        return shutil.which(name)
    exts = [e for e in (os.environ.get("PATHEXT") or ".COM;.EXE;.BAT;.CMD").split(";") if e]
    names = [name] if name.lower().endswith(tuple(e.lower() for e in exts)) else [name + e for e in exts]
    for folder in os.environ.get("PATH", "").split(os.pathsep):
        folder = folder.strip('"')
        if not os.path.isabs(folder):  # "" and "." are the current folder too
            continue
        for n in names:
            p = os.path.join(folder, n)
            if os.path.exists(p) and not os.path.isdir(p):
                return p
    return None


def on_network_share(p: str) -> bool:
    r"""\\server\share, also written with / or as \??\UNC\server. Opening one signs you in to that server."""
    return bool(re.match(r"[\\/]{2}|[\\/]\?\?[\\/]", p.strip().strip("\"'")))


def git_author() -> list[str]:
    """The name and address git puts on your commits in every repo that doesn't set its own."""
    out = []
    git = find_program("git")
    if not git:
        return out
    for key in ("user.name", "user.email"):
        try:
            r = subprocess.run([git, "config", "--global", "--get", key], stdin=subprocess.DEVNULL,
                               capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=5)
        except (OSError, subprocess.SubprocessError):
            return []
        if r.returncode == 0 and r.stdout.strip():
            out.append(r.stdout.strip())
    return out


def resolve_command(cmd: list[str]) -> list[str]:
    """On Windows `claude` is really claude.cmd or claude.exe: find the real file, on PATH only."""
    if not cmd:
        raise SystemExit("airlock run: no command given (e.g. airlock run -- claude)")
    found = find_program(cmd[0])
    if not found and IS_WINDOWS and not os.path.dirname(cmd[0]):  # a bare name would be looked up in the current folder
        raise FileNotFoundError(cmd[0])
    return [found, *cmd[1:]] if found else cmd


def launch(cmd: list[str], env: dict, windows: bool | None = None) -> int:
    """Run cmd with env and hand its exit code back.

    On macOS/Linux this replaces the current process (exec). On Windows exec
    returns to the shell straight away and re-splits arguments with spaces, so
    there we start a child, wait for it, and pass its exit code back.
    """
    windows = IS_WINDOWS if windows is None else windows
    if IS_WINDOWS:  # an npm claude.cmd runs `node`: cmd.exe must not take one from the project folder
        env = {"NoDefaultCurrentDirectoryInExePath": "1", **env}
    try:
        cmd = resolve_command(cmd)
        if not windows:
            os.execvpe(cmd[0], cmd, env)
        return subprocess.call(cmd, env=env)
    except KeyboardInterrupt:  # Ctrl-C goes to the child too; don't print a traceback
        return 130
    except FileNotFoundError as e:
        raise SystemExit(f"airlock run: {cmd[0]!r} wasn't found. Check that it is installed and on your PATH "
                         "(for Claude Code, `claude --version` should work in this terminal).") from e
    except OSError as e:
        raise SystemExit(f"airlock run: could not start {cmd[0]!r}: {e.strerror or e}") from e


# The text goes in through environment variables, never into the script itself,
# so nothing in a title or detail can change what PowerShell runs.
_PS_TOAST = r"""
$t = $env:AIRLOCK_TITLE; $b = $env:AIRLOCK_BODY
try {
  [Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime] | Out-Null
  [Windows.Data.Xml.Dom.XmlDocument, Windows.Data.Xml.Dom.XmlDocument, ContentType = WindowsRuntime] | Out-Null
  $x = New-Object Windows.Data.Xml.Dom.XmlDocument
  $x.LoadXml('<toast><visual><binding template="ToastGeneric"><text/><text/></binding></visual></toast>')
  $n = $x.GetElementsByTagName('text')
  $n.Item(0).AppendChild($x.CreateTextNode($t)) | Out-Null
  $n.Item(1).AppendChild($x.CreateTextNode($b)) | Out-Null
  $app = '{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}\WindowsPowerShell\v1.0\powershell.exe'
  [Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier($app).Show(
    [Windows.UI.Notifications.ToastNotification]::new($x))
} catch {
  Add-Type -AssemblyName System.Windows.Forms
  $i = New-Object System.Windows.Forms.NotifyIcon
  $i.Icon = [System.Drawing.SystemIcons]::Warning
  $i.Visible = $true
  $i.ShowBalloonTip(8000, $t, $b, [System.Windows.Forms.ToolTipIcon]::Warning)
  Start-Sleep -Seconds 8
  $i.Dispose()
}
"""


def notify_command(title: str, body: str, platform: str | None = None) -> tuple[list[str], dict | None]:
    """The command (and extra env) that shows a desktop notification. Empty if unsupported."""
    platform = platform or sys.platform
    title, body = "airlock: " + title, body[:200]
    if platform == "darwin":
        import json
        script = f"display notification {json.dumps(body)} with title {json.dumps(title)}"
        return ["osascript", "-e", script], None
    if platform.startswith("linux"):
        return ["notify-send", title, body], None
    if platform in ("win32", "cygwin"):
        exe = find_program("powershell") or find_program("pwsh") or os.path.join(
            os.environ.get("SystemRoot", r"C:\Windows"), "System32", "WindowsPowerShell", "v1.0", "powershell.exe")
        return ([exe, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-WindowStyle", "Hidden",
                 "-Command", _PS_TOAST], {"AIRLOCK_TITLE": title, "AIRLOCK_BODY": body})
    return [], None


def notify(title: str, body: str) -> None:
    """Best effort. A missing notifier never breaks the proxy; the console line always prints."""
    cmd, extra = notify_command(title, body)
    if not cmd:
        return
    kwargs: dict = {"stdout": subprocess.DEVNULL, "stderr": subprocess.DEVNULL}
    if extra:
        kwargs["env"] = {**os.environ, **extra}
    if IS_WINDOWS:
        kwargs["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    try:
        subprocess.Popen(cmd, **kwargs)
    except OSError:
        pass


def setup_console() -> None:
    """Never crash or garble output on a cp1252 Windows console.

    Text that the console can't show is escaped instead of raising, and on
    Windows the console is switched to UTF-8 and to colour (VT) mode.
    """
    if IS_WINDOWS:
        try:
            import ctypes
            k = ctypes.windll.kernel32
            k.SetConsoleOutputCP(65001)
            for handle in (-11, -12):  # stdout, stderr
                h = k.GetStdHandle(handle)
                mode = ctypes.c_uint32()
                if k.GetConsoleMode(h, ctypes.byref(mode)):
                    k.SetConsoleMode(h, mode.value | 0x0004)  # ENABLE_VIRTUAL_TERMINAL_PROCESSING
        except Exception:
            pass
    for stream in (sys.stdout, sys.stderr):
        try:
            if IS_WINDOWS:
                stream.reconfigure(encoding="utf-8", errors="backslashreplace")
            else:
                stream.reconfigure(errors="backslashreplace")
        except (AttributeError, ValueError):
            pass

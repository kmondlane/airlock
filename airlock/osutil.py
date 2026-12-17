"""Things that differ between macOS, Linux and Windows.

Kept in one place so the rest of airlock doesn't branch on the platform.
"""
from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys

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


def git_author() -> list[str]:
    """The name and address git puts on your commits in every repo that doesn't set its own."""
    out = []
    for key in ("user.name", "user.email"):
        try:
            r = subprocess.run(["git", "config", "--global", "--get", key], stdin=subprocess.DEVNULL,
                               capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=5)
        except (OSError, subprocess.SubprocessError):
            return []
        if r.returncode == 0 and r.stdout.strip():
            out.append(r.stdout.strip())
    return out


def resolve_command(cmd: list[str]) -> list[str]:
    """On Windows `claude` is really claude.cmd or claude.exe: find the real file."""
    if not cmd:
        raise SystemExit("airlock run: no command given (e.g. airlock run -- claude)")
    found = shutil.which(cmd[0])
    return [found, *cmd[1:]] if found else cmd


def launch(cmd: list[str], env: dict, windows: bool | None = None) -> int:
    """Run cmd with env and hand its exit code back.

    On macOS/Linux this replaces the current process (exec). On Windows exec
    returns to the shell straight away and re-splits arguments with spaces, so
    there we start a child, wait for it, and pass its exit code back.
    """
    windows = IS_WINDOWS if windows is None else windows
    cmd = resolve_command(cmd)
    try:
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
        exe = shutil.which("powershell") or shutil.which("pwsh") or "powershell"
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

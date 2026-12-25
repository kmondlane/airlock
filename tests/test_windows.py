"""Windows-specific behaviour, checked offline on any OS.

  python3 tests/test_windows.py

Covers: `airlock run` waiting for the child and keeping arguments with spaces,
backslash / Git Bash paths, Windows home folders, the toast command, the
PowerShell launcher, and output that never crashes on a cp1252 console.
All names and paths here are made up.
"""
import os
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from airlock import __main__ as cli  # noqa: E402
from airlock import config as cfgmod, detect, engine, osutil, proxy  # noqa: E402
from airlock.ledger import Ledger  # noqa: E402


class Paths(unittest.TestCase):
    def test_norm_forms_agree(self):
        want = "c:/users/alex/code/acme"
        for p in [r"C:\Users\Alex\Code\Acme", r"C:\Users\Alex\Code\Acme" + "\\", "C:/Users/Alex/Code/Acme/",
                  r"C:\\Users\\Alex\\Code\\Acme", "/c/Users/Alex/Code/Acme"]:
            self.assertEqual(osutil.norm_path(p, windows=True), want, p)

    def test_within(self):
        parent = r"C:\Users\Alex\Code\Acme"
        for child in [r"C:\Users\Alex\Code\Acme\api", "c:/users/alex/code/acme/api", "/c/users/alex/code/acme/api",
                      r"C:\\Users\\Alex\\Code\\Acme\\api", parent]:
            self.assertTrue(osutil.path_within(child, parent), child)
        for child in [r"C:\Users\Alex\Code\Acmeish", r"D:\Users\Alex\Code\Acme\api", r"C:\Users\Alex\Code"]:
            self.assertFalse(osutil.path_within(child, parent), child)

    def test_posix_stays_case_sensitive(self):
        if osutil.IS_WINDOWS:
            self.skipTest("POSIX only")
        self.assertTrue(osutil.path_within("/home/alex/code/acme/x", "/home/alex/code/acme/"))
        self.assertFalse(osutil.path_within("/home/alex/Code/acme/x", "/home/alex/code/acme"))

    def test_identity_for_windows_cwd(self):
        cfg = cfgmod.Config(raw={}, identities={
            "work": cfgmod.Identity("work", paths=[r"C:\Users\Alex Doe\Code\Acme"]),
            "personal": cfgmod.Identity("personal", paths=[r"C:\Users\Alex Doe"]),
        })
        self.assertEqual(cfg.identity_for_path(r"C:\Users\Alex Doe\Code\Acme\api"), "work")
        self.assertEqual(cfg.identity_for_path("/c/Users/Alex Doe/notes"), "personal")
        self.assertIsNone(cfg.identity_for_path(r"D:\elsewhere"))

    def test_a_network_share_is_never_opened(self):
        home = Path(tempfile.mkdtemp())
        cfg = cfgmod.Config(raw=dict(cfgmod.DEFAULT_CONFIG, default_identity="personal"), identities={
            "work": cfgmod.Identity("work"), "personal": cfgmod.Identity("personal")})
        eng = engine.Engine(cfg, home, None, log=lambda m: None)
        self.addCleanup(eng.ledger.close)
        cfg.identities["work"].paths.append(r"\\wsl.localhost\Ubuntu\home\alex\acme")
        shares = [r"\\files.example\s\x", "//files.example/s/x", r"\/files.example\s", r"\\?\UNC\files.example\s",
                  r"\??\UNC\files.example\s"]
        with mock.patch.object(Path, "resolve", autospec=True, side_effect=AssertionError("opened")), \
                mock.patch.object(detect, "load_env_secrets", side_effect=AssertionError("opened")):
            for share in shares:
                body = {"messages": [{"role": "user", "content": f"Working directory: {share}\n"}]}
                self.assertEqual(eng.filter_request(body, {}).identity, "personal")
            # one you configured is still recognised by its name
            self.assertEqual(cfg.identity_for_path(r"\\wsl.localhost\Ubuntu\home\alex\acme\api"), "work")
        for local in ("/home/alex", r"C:\Users\alex", "/c/Users/alex", "~/code"):
            self.assertFalse(osutil.on_network_share(local), local)

    def test_cwd_line_with_spaces_and_backslashes(self):
        for text, want in [
            ("Primary working directory: C:\\Users\\Alex Doe\\Code\\Acme\r\nIs a git repository: true",
             "C:\\Users\\Alex Doe\\Code\\Acme"),
            ("Working directory: /c/Users/Alex Doe/Code/Acme  \n", "/c/Users/Alex Doe/Code/Acme"),
        ]:
            m = engine._CWD.search(text)
            self.assertIsNotNone(m)
            self.assertEqual(m.group(1), want)


class HomeFolders(unittest.TestCase):
    def users(self, text):
        return {s.value for s in detect.rule_spans(text) if s.type == "USER"}

    def test_forms(self):
        self.assertEqual(self.users(r"open C:\Users\Alex Doe\Code\Acme\a.py"), {"Alex Doe"})
        self.assertEqual(self.users(r'"cwd": "C:\\Users\\adoe\\Code"'), {"adoe"})
        self.assertEqual(self.users("C:/Users/adoe/Code"), {"adoe"})
        self.assertEqual(self.users("/c/Users/adoe/Code"), {"adoe"})
        self.assertEqual(self.users("/home/adoe/code"), {"adoe"})

    def test_shared_folders_skipped(self):
        self.assertEqual(self.users(r"C:\Users\Public\Documents and C:\Users\Default\x"), set())


class Launch(unittest.TestCase):
    def test_waits_keeps_spaces_and_returns_code(self):
        out = Path(tempfile.mkdtemp()) / "out.txt"
        code = ("import sys, time, pathlib; time.sleep(1.0); "
                "pathlib.Path(sys.argv[1]).write_text(sys.argv[2]); sys.exit(3)")
        t0 = time.time()
        rc = osutil.launch([sys.executable, "-c", code, str(out), "two words here"], dict(os.environ), windows=True)
        self.assertGreaterEqual(time.time() - t0, 0.9, "returned before the child finished")
        self.assertEqual(rc, 3)
        self.assertEqual(out.read_text(), "two words here")

    def test_missing_command_exits_cleanly(self):
        with self.assertRaises(SystemExit):
            osutil.launch(["airlock-no-such-command-xyz"], dict(os.environ), windows=True)

    def test_a_program_in_the_project_folder_is_not_run(self):
        # Windows looks in the current folder before PATH; checked here with PATHEXT set by hand
        base = Path(tempfile.mkdtemp())
        project, tools = base / "project", base / "tools"
        for d in (project, tools):
            d.mkdir()
            for n in ("claude.CMD", "git.EXE"):
                (d / n).write_text("")
        (project / "only-here.CMD").write_text("")
        old = os.getcwd()
        self.addCleanup(os.chdir, old)
        os.chdir(project)
        path = os.pathsep.join(["", ".", str(tools)])
        with mock.patch.dict(os.environ, PATH=path, PATHEXT=".COM;.EXE;.BAT;.CMD"):
            find = lambda n: osutil.find_program(n, windows=True)  # noqa: E731
            self.assertEqual(find("claude"), str(tools / "claude.CMD"))
            self.assertEqual(find("git"), str(tools / "git.EXE"))
            self.assertEqual(find("git.EXE"), str(tools / "git.EXE"))
            self.assertIsNone(find("only-here"))
            with mock.patch.object(osutil, "IS_WINDOWS", True), mock.patch.object(osutil.subprocess, "call") as call:
                call.return_value = 0
                osutil.launch(["claude", "-p"], {})
                self.assertEqual(call.call_args.args[0], [str(tools / "claude.CMD"), "-p"])
                self.assertIn("NoDefaultCurrentDirectoryInExePath", call.call_args.kwargs["env"])
                call.reset_mock()
                with self.assertRaises(SystemExit):  # never handed to Windows as a bare name
                    osutil.launch(["only-here"], {})
                call.assert_not_called()

    def test_run_command_end_to_end(self):
        # the real `airlock run` path: proxy env is set, the child's exit code comes back
        import threading
        from http.server import ThreadingHTTPServer
        home = Path(tempfile.mkdtemp())
        cfg = cfgmod.Config(raw=dict(cfgmod.DEFAULT_CONFIG), identities={"personal": cfgmod.Identity("personal")})
        eng = engine.Engine(cfg, home, None, log=lambda m: None)
        srv = ThreadingHTTPServer(("127.0.0.1", 0), proxy.make_handler(
            eng, "http://127.0.0.1:9", None, cfgmod.proxy_token(home)))
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        port = srv.server_port
        try:
            env = dict(os.environ, PYTHONPATH=str(ROOT), AIRLOCK_HOME=str(home))
            code = "import os, sys; print(os.environ.get('ANTHROPIC_BASE_URL'), sys.argv[1]); sys.exit(5)"
            p = subprocess.run([sys.executable, "-m", "airlock", "run", "--port", str(port), "--",
                                sys.executable, "-c", code, "a b c"],
                               cwd=ROOT, env=env, capture_output=True, text=True, timeout=30)
        finally:
            srv.shutdown()
            srv.server_close()
        self.assertEqual(p.returncode, 5, p.stderr)
        self.assertIn(f"http://127.0.0.1:{port} a b c", p.stdout)


class Toast(unittest.TestCase):
    def test_text_goes_in_env_not_script(self):
        title, body = "work -> personal", "x'; Remove-Item C:\\ -Recurse; '\"$(whoami)\""
        cmd, extra = osutil.notify_command(title, body, platform="win32")
        self.assertTrue(cmd and cmd[0])
        self.assertIn("-Command", cmd)
        script = cmd[-1]
        self.assertNotIn("Remove-Item", script)
        self.assertNotIn("whoami", script)
        self.assertIn("$env:AIRLOCK_TITLE", script)
        self.assertIn("ShowBalloonTip", script, "needs the fallback when toasts fail")
        self.assertEqual(extra["AIRLOCK_BODY"], body)
        self.assertTrue(extra["AIRLOCK_TITLE"].endswith(title))

    def test_other_platforms(self):
        self.assertEqual(osutil.notify_command("t", "b", platform="linux")[0][0], "notify-send")
        self.assertEqual(osutil.notify_command("t", "b", platform="darwin")[0][0], "osascript")
        self.assertEqual(osutil.notify_command("t", "b", platform="sunos5"), ([], None))


class Launcher(unittest.TestCase):
    def test_cmd_shim(self):
        data = (ROOT / "bin" / "airlock.cmd").read_bytes()
        self.assertIn(b"\r\n", data)
        self.assertNotIn(b"\n", data.replace(b"\r\n", b""), "every line must end in CRLF")
        text = data.decode("ascii")
        starts = [ln for ln in text.splitlines() if ln.endswith("%*")]
        self.assertEqual(len(starts), 2)
        for ln in starts:  # -I: no module comes from the current folder
            self.assertRegex(ln, r'^  (py -3|python) -I -X utf8 -c "%AIRLOCK_START%" "%AIRLOCK_ROOT%" %\*$')
        self.assertIn(f'set "AIRLOCK_START={cli._ISOLATED}"', text)
        self.assertIn('set "NoDefaultCurrentDirectoryInExePath=1"', text)
        self.assertIn("exit /b %ERRORLEVEL%", text)

    def test_gitattributes_pins_line_endings(self):
        ga = (ROOT / ".gitattributes").read_text()
        self.assertIn("*.cmd text eol=crlf", ga)
        self.assertIn("bin/airlock text eol=lf", ga)


class Console(unittest.TestCase):
    def test_report_on_cp1252_console(self):
        home = Path(tempfile.mkdtemp())
        led = Ledger(home)
        led.add_event("detail", "NAME 'Zo\u00eb \u2026 \u4e2d' belongs to work", "work", "personal",
                      "claude-code", "blocked")
        env = dict(os.environ, PYTHONPATH=str(ROOT), AIRLOCK_HOME=str(home), PYTHONIOENCODING="cp1252")
        env.pop("PYTHONUTF8", None)
        p = subprocess.run([sys.executable, "-m", "airlock", "report"], cwd=ROOT, env=env,
                           capture_output=True, timeout=30)
        self.assertEqual(p.returncode, 0, p.stderr.decode("utf-8", "replace"))
        self.assertIn(b"belongs to work", p.stdout)

    def test_engine_source_prints_ascii_preview(self):
        src = (ROOT / "airlock" / "engine.py").read_text(encoding="utf-8")
        self.assertNotIn("\u2026", src, "the ellipsis character showed as junk on cp1252")


if __name__ == "__main__":
    unittest.main(verbosity=2)

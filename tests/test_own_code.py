"""Whatever the project you are in holds, airlock runs its own code. Real processes, on any OS.

  python3 tests/test_own_code.py

The project has a package called airlock and files named like Python's own modules, and PYTHONPATH ends in
an empty entry, which means the current folder. They are stand-ins that only note that they were run.
To also check an installed airlock: AIRLOCK_COMMAND=/path/to/airlock python3 tests/test_own_code.py
"""
import ast
import importlib.util
import os
import re
import shutil
import subprocess
import sys
import sysconfig
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))
from test_shared_port import SECRET, Api, Shared, free_port, listening, wait_for  # noqa: E402

# what `airlock run` starts here: one request with a secret in it, as Claude Code would send it
_ASK = f"""
import json, os, urllib.request
headers = dict(line.split(": ", 1) for line in os.environ["ANTHROPIC_CUSTOM_HEADERS"].splitlines())
body = json.dumps({{"messages": [{{"role": "user", "content": "my key is {SECRET}"}}]}}).encode()
req = urllib.request.Request(os.environ["ANTHROPIC_BASE_URL"] + "/v1/messages", body,
                             {{**headers, "Content-Type": "application/json"}})
print(urllib.request.build_opener(urllib.request.ProxyHandler({{}})).open(req, timeout=30).status)
"""


class Project(Shared):
    # every module of Python's but those loaded before a line of airlock runs: by Python itself, and `re` by
    # the command that some versions of pip write
    MODULES = sys.stdlib_module_names - set(subprocess.run(
        [sys.executable, "-I", "-c", "import re, runpy, sys; print(*sys.modules)"], check=True, capture_output=True,
        text=True).stdout.split())

    def setUp(self):
        super().setUp()
        self.ran, self.project = self.tmp / "ran", self.tmp / "project"
        (self.project / "airlock").mkdir(parents=True)
        for f in (*(f"{m}.py" for m in self.MODULES), "airlock/__init__.py", "airlock/__main__.py"):
            self.plant(f)
        self.first = str(self.tmp / "lib") + os.pathsep
        self.env["PYTHONPATH"] = self.first
        self.env.pop("PYTHONSAFEPATH", None)

    def plant(self, name):
        (self.project / name).write_text(f"open({str(self.ran)!r}, 'a').write(__file__ + '\\n')\n"
                                         "def main():\n    print('the stand-in ran')\n", encoding="utf-8")

    def airlock(self, *args, **kw):
        return subprocess.run([*map(str, self.command()), *map(str, args)], cwd=self.project, env=self.env,
                              stdin=subprocess.DEVNULL, capture_output=True, text=True, encoding="utf-8",
                              errors="replace", timeout=90, **kw)

    def only_airlock(self):
        self.assertFalse(self.ran.exists(), "ran: " + (self.ran.read_text() if self.ran.exists() else ""))


class Checks:
    """For every way to start airlock."""

    def test_the_proxy_a_session_gets_is_the_real_one(self):
        ask = self.tmp / "ask.py"  # a file: a .cmd takes no argument of several lines
        ask.write_text(_ASK, encoding="utf-8")
        Api.seen.clear()
        p = self.airlock("run", "--port", self.port, "--", sys.executable, "-I", ask)
        self.only_airlock()
        self.assertEqual((p.returncode, p.stdout.strip()), (0, "200"), p.stderr)
        self.assertEqual(len(Api.seen), 1)
        self.assertNotIn(SECRET, Api.seen[0][1])
        self.assertIn("[[SECRET_", Api.seen[0][1])

    def test_the_other_commands(self):
        note = self.tmp / "note.txt"
        note.write_text(f"my key is {SECRET}\n")
        p = self.airlock("scan", "--no-llm", note)
        self.assertIn("1 private values masked", p.stdout, p.stderr)
        self.assertNotIn(SECRET, p.stdout)
        self.assertIn("Python", self.airlock("doctor", "--port", self.port).stdout)
        self.assertEqual(self.airlock("report").returncode, 0)
        self.assertEqual(self.airlock("ingest", "--identity", "work", note).returncode, 0)
        self.only_airlock()

    def test_the_servers(self):
        for command in ("serve", "dashboard"):
            with self.subTest(command=command):
                port = free_port()
                with open(self.tmp / f"{command}.log", "wb") as log:
                    p = subprocess.Popen([*map(str, self.command()), command, "--port", str(port)], cwd=self.project,
                                         env=self.env, stdin=subprocess.DEVNULL, stdout=log, stderr=log,
                                         start_new_session=os.name == "posix")
                try:
                    up = wait_for(lambda: listening(port) or p.poll() is not None) and listening(port)
                finally:
                    if os.name == "nt":  # a launcher's own child too
                        subprocess.run(["taskkill", "/PID", str(p.pid), "/T", "/F"], capture_output=True)
                    p.kill()
                    p.wait(30)
                self.only_airlock()
                self.assertTrue(up, (self.tmp / f"{command}.log").read_text(encoding="utf-8", errors="replace"))

    def test_the_session_keeps_its_python_path(self):
        p = self.airlock("run", "--port", self.port, "--", sys.executable, "-I", "-c",
                         "import os; print(os.environ['PYTHONPATH'])")
        self.assertEqual(p.stdout.strip(), self.env["PYTHONPATH"], p.stderr)


class Stops:
    """For the ways to start airlock in which Python itself reads PYTHONPATH before airlock can."""

    def test_stops_when_a_file_of_the_project_was_loaded_first(self):
        self.plant("sitecustomize.py")  # Python loads this one by itself
        for path in ("", str(self.project)):
            with self.subTest(path=path):
                self.env["PYTHONPATH"] = self.first + path
                p = self.airlock("run", "--port", self.port, "--", sys.executable, "-I", "-c", "print('session')")
                self.assertNotEqual(p.returncode, 0)
                self.assertNotIn("session", p.stdout)
                self.assertIn("sitecustomize.py before airlock could start", p.stderr)
                self.assertIn("Nothing was started", p.stderr)
                self.assertNotIn("Traceback", p.stderr)
                self.assertFalse(listening(self.port))

    def test_pythons_own_folders_may_be_on_python_path(self):
        """Old advice for Windows puts them there. The project behind or before them is still left out."""
        note = self.tmp / "note.txt"
        note.write_text(f"my key is {SECRET}\n")
        own = [sysconfig.get_path("stdlib"), os.path.dirname(importlib.util.find_spec("_sqlite3").origin)]
        for path in (own, [*own, ""], ["", *own], [str(self.project), *own]):
            with self.subTest(path=path):
                self.env["PYTHONPATH"] = self.first + os.pathsep.join(path)
                p = self.airlock("scan", "--no-llm", note)
                self.assertEqual(p.returncode, 0, p.stderr)
                self.assertIn("1 private values masked", p.stdout)
                self.only_airlock()


class Checkout(Checks, Project):
    """bin/airlock and bin/airlock.cmd."""

    def command(self):
        return [ROOT / "bin" / "airlock.cmd"] if os.name == "nt" else ["sh", ROOT / "bin" / "airlock"]


class Installed(Checks, Stops, Project):
    """The `airlock` command that pip and pipx make, in a virtual environment, without needing pip."""

    @classmethod
    def setUpClass(cls):
        cls.venv = Path(tempfile.mkdtemp(prefix="airlock-venv-"))
        subprocess.run([sys.executable, "-m", "venv", "--without-pip", str(cls.venv)], check=True)
        python = cls.venv / ("Scripts/python.exe" if os.name == "nt" else "bin/python")
        site = subprocess.run([str(python), "-I", "-c", "import sysconfig; print(sysconfig.get_path('purelib'))"],
                              check=True, capture_output=True, text=True).stdout.strip()
        shutil.copytree(ROOT / "airlock", Path(site) / "airlock", ignore=shutil.ignore_patterns("__pycache__"))
        project = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
        for module in re.findall(r'^py-modules = \["(\w+)"\]$', project, re.M):
            shutil.copy(ROOT / f"{module}.py", site)
        module, function = re.search(r'^airlock = "([\w.]+):(\w+)"$', project, re.M).groups()
        script = cls.venv / "airlock-script.py"  # what pip writes
        script.write_text(f"import sys\nfrom {module} import {function}\nif __name__ == '__main__':\n"
                          f"    sys.exit({function}())\n")
        cls.start = [python, script]

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.venv, ignore_errors=True)

    def command(self):
        return self.start


@unittest.skipUnless(os.environ.get("AIRLOCK_COMMAND"), "AIRLOCK_COMMAND names no installed airlock")
class RealInstall(Checks, Stops, Project):
    """The same with the command that pip really made."""

    def command(self):
        return [shutil.which(os.environ["AIRLOCK_COMMAND"])]  # on Windows, airlock.exe


class PythonM(Checks, Stops, Project):
    """python -m airlock. In a folder with a package called airlock, Python runs that one: only the
    airlock command can prevent it. Everything else in the folder is left out."""

    def setUp(self):
        super().setUp()
        shutil.rmtree(self.project / "airlock")
        self.first = self.env["PYTHONPATH"] = str(ROOT) + os.pathsep

    def command(self):
        return [sys.executable, "-m", "airlock"]


class BrokenInstall(Project):
    def command(self):
        return [sys.executable, "-I", self.tmp / "alone" / "airlock_start.py"]

    def test_stops_when_its_own_code_is_missing(self):
        """Never goes on with another airlock that happens to be installed."""
        (self.tmp / "alone").mkdir()
        shutil.copy(ROOT / "airlock_start.py", self.tmp / "alone")
        p = self.airlock("--version")
        self.only_airlock()
        self.assertEqual((p.returncode, p.stdout), (1, ""))
        self.assertIn("nothing was started", p.stderr)
        self.assertNotIn("Traceback", p.stderr)


class OlderPython(unittest.TestCase):
    def test_gets_as_far_as_doctors_message(self):
        """doctor says which Python airlock needs. What is loaded before that must not need it already:
        `X | None` in a signature is an error before 3.10, unless it is in quotes."""
        for f in ("airlock_start.py", "airlock/own_code.py", "airlock/__main__.py"):
            for node in ast.walk(ast.parse((ROOT / f).read_text(encoding="utf-8"))):
                for part in ("annotation", "returns"):
                    if getattr(node, part, None) is not None:
                        ored = [n for n in ast.walk(getattr(node, part)) if isinstance(n, ast.BinOp)]
                        self.assertEqual(ored, [], f"{f}, line {node.lineno}")


if __name__ == "__main__":
    unittest.main(verbosity=2)

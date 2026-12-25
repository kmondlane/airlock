"""Makes sure that what runs is airlock's code and Python's own, not a file of the project you are in.

This runs before airlock imports anything else, so it uses only `os` and `sys`, which Python has always
loaded by then. (`from __future__ import ...` would load a file too.)
"""
import os
import sys


def _real(folder: str) -> str | None:
    try:
        return os.path.normcase(os.path.realpath(folder))  # "" is the current folder
    except OSError:  # which can be gone
        return None


def leave_out_the_project(searched: list[str]) -> None:
    """Search modules in `searched`, but not in the current folder or the folders on PYTHONPATH.

    airlock needs nothing but Python's standard library, so nothing it uses can be there. Your PYTHONPATH
    itself stays as it is for the command that `airlock run` starts. Stops airlock if Python has already
    loaded something from one of those folders: then it can't be sure what it is running.
    """
    if sys.flags.isolated:  # python -I: they were never searched
        sys.path[:] = searched
        return
    outside = {_real(p) for p in ("", *os.environ.get("PYTHONPATH", "").split(os.pathsep))}
    outside.discard(_real(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))  # airlock is there
    for name, module in list(sys.modules.items()):
        file = getattr(module, "__file__", None)
        if not file or "." in name or name == "__main__":
            continue
        folder = os.path.dirname(file)
        if hasattr(module, "__path__"):  # a package: what was searched is the folder it is in
            folder = os.path.dirname(folder)
        if _real(folder) in outside:
            sys.exit(f"airlock: Python loaded {file} before airlock could start, so airlock can't be sure that it runs "
                     "its own code. Nothing was started or sent. Take that folder out of PYTHONPATH in this terminal and "
                     "try again (an empty entry there means the current folder). If you typed python -m airlock, "
                     "use the airlock command.")
    sys.path[:] = [p for p in searched if _real(p) not in outside]
    sys.pycache_prefix = None  # PYTHONPYCACHEPREFIX can be a folder in the project too

"""Starts airlock from the folder this file is in, and from nowhere else.

The `airlock` command, bin/airlock, bin/airlock.cmd, the ui/ dashboard and the proxy that `airlock run`
starts all come through here. Python looks for modules in the folders on PYTHONPATH before its own, and an
empty entry there (a ":" too many) means the current folder: the project you are in. That project may have
a package called airlock, or a json.py. Neither may take the place of airlock's own code.
"""
import os
import sys


def main():
    here = os.path.dirname(os.path.abspath(__file__))
    searched, sys.path[:] = sys.path[:], [here]
    try:
        if "airlock" in sys.modules:  # loaded before us, from who knows where
            raise ImportError("another airlock was loaded first")
        from airlock.own_code import leave_out_the_project
    except ImportError as e:
        sys.exit(f"airlock: its own code in {here} can't be loaded ({e}), so nothing was started. Install airlock again.")
    leave_out_the_project(searched)
    from airlock.__main__ import main as run
    return run()


if __name__ == "__main__":
    sys.exit(main())

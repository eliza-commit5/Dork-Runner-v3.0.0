"""Command-line entry point (kept so `python dork_runner.py dorks_<case>.txt` still works).

For the desktop app, double-click "Dork Runner.bat" or run:  python -m dorkrunner
"""
from dorkrunner.cli import main

if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""
run_victim.py - Plays the VICTIM side of the live exfiltration demo.

Copies demo/victim-pkg into an isolated sandbox and runs `npm install`.
The package's postinstall script runs automatically and sends a FAKE
token to the local attacker panel (demo/attacker_server.py) - which you
should already have running in another terminal.

Then it runs our scanner to show the package would have been caught
BEFORE installation.

Usage:
  # terminal 1:  python demo/attacker_server.py
  # terminal 2:  python demo/run_victim.py
"""

import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PKG = ROOT / "demo" / "victim-pkg"


def line(ch="-"):
    print("\n" + ch * 60)


def main():
    if not shutil.which("npm"):
        print("This demo needs Node.js (and npm): https://nodejs.org")
        sys.exit(1)

    sandbox = Path(tempfile.mkdtemp(prefix="victim_"))
    target = sandbox / "victim-pkg"
    shutil.copytree(PKG, target)

    try:
        line("=")
        print("  VICTIM - running 'npm install' (postinstall fires automatically)")
        print("  Watch the attacker panel at http://127.0.0.1:8777")
        line("=")
        res = subprocess.run(
            "npm install --no-audit --no-fund",
            cwd=target, capture_output=True, text=True, shell=True,
            encoding="utf-8", errors="replace",
        )
        print(res.stdout or res.stderr)

        line()
        print("Now our scanner - it would have flagged this BEFORE install:")
        line()
        subprocess.run(
            [sys.executable, str(ROOT / "scanner" / "npm_scanner.py"),
             str(PKG), "--pretty"],
        )
    finally:
        shutil.rmtree(sandbox, ignore_errors=True)


if __name__ == "__main__":
    main()

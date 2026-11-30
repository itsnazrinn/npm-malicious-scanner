#!/usr/bin/env python3
"""
live_attack.py - LIVE ATTACK DEMO (safe)

Shows that a malicious package's `postinstall` script runs
AUTOMATICALLY during `npm install`, with no warning.

ACT A:  in an isolated sandbox, `npm install` auto-runs the postinstall
ACT B:  our scanner catches the same package BEFORE installation

The payload is completely harmless (it only prints a message). Everything
happens in a temporary sandbox folder that is deleted afterwards.

Run from the repo root:
  python demo/live_attack.py
"""

import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PKG = ROOT / "demo" / "malicious-sample"


def have(cmd):
    return shutil.which(cmd) is not None


def line(ch="-"):
    print("\n" + ch * 60)


def main():
    if not (have("npm") and have("node")):
        print("This demo needs Node.js (and npm): https://nodejs.org")
        print("Install Node, then run again.")
        sys.exit(1)

    line("=")
    print("  LIVE ATTACK DEMO - 'malicious-sample'")
    print("  (payload is harmless; everything happens in a temp sandbox)")
    line("=")

    sandbox = Path(tempfile.mkdtemp(prefix="npm_demo_"))
    target = sandbox / "victim-project"
    shutil.copytree(PKG, target)

    try:
        line()
        print("ACT A - The victim just runs 'npm install'...")
        print(f"(sandbox: {target})")
        line()
        # No network, no dependencies: only lifecycle scripts run.
        # shell=True -> npm.cmd is found correctly on Windows.
        res = subprocess.run(
            "npm install --no-audit --no-fund",
            cwd=target, capture_output=True, text=True, shell=True,
            encoding="utf-8", errors="replace",
        )
        print(res.stdout or res.stderr)
        print(">>> See? The postinstall ran AUTOMATICALLY, with no prompt. <<<")

        line()
        print("ACT B - Our scanner would have caught it BEFORE install:")
        line()
        subprocess.run(
            [sys.executable, str(ROOT / "scanner" / "npm_scanner.py"),
             str(PKG), "--pretty"],
        )

        line("=")
        print("  CONCLUSION: install scripts run automatically, so scanning")
        print("  packages BEFORE installation is critical.")
        print("  Defense: `npm install --ignore-scripts` + static analysis.")
        line("=")
    finally:
        shutil.rmtree(sandbox, ignore_errors=True)


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""
evasion_study.py - Measures the scanner's RESISTANCE TO EVASION.

This backs the second half of the title. It has two parts:

Part A - Ablation: detection (recall) on the malicious set as heuristics are
         switched on one by one. Shows what each heuristic contributes.

Part B - Evasion: each malicious payload is obfuscated (the whole payload is
         base64-encoded and wrapped in eval(atob(...))), hiding every keyword.
         We then compare a NAIVE detector (behavioural keywords only) with the
         FULL detector, on original vs obfuscated packages. This shows that
         obfuscation defeats keyword matching, while the obfuscation + entropy
         heuristics restore detection.

All payloads are harmless; obfuscation is applied only to measure detector
robustness (adversarial-robustness testing), not to build attack tooling.

Run from the repo root (after make_sample_dataset.py):
  python evaluation/evasion_study.py
"""

import base64
import shutil
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scanner"))
from npm_scanner import scan_package, read_package_json  # noqa: E402

MAL = ROOT / "sample_dataset" / "malicious"

# Detector configurations
NAIVE = dict(enabled_rules={"install_hook", "network", "credential_access",
                            "shell_exec", "filesystem_write"},
             use_entropy=False, use_combos=False)   # behavioural keywords only
FULL = dict(enabled_rules=None, use_entropy=True, use_combos=True)


def recall(pkgs, **cfg):
    caught = sum(1 for p in pkgs if scan_package(p, **cfg)["verdict"] == "MALICIOUS")
    return caught, len(pkgs)


def obfuscate_into(pkg_dir: Path, dest: Path):
    """Copy a package and base64-wrap its payload so keywords are hidden."""
    shutil.copytree(pkg_dir, dest)
    for js in list(dest.rglob("*.js")):
        src = js.read_text(encoding="utf-8", errors="ignore")
        b64 = base64.b64encode(src.encode()).decode()
        # Whole payload hidden inside a blob, decoded+run at runtime
        js.write_text(f"eval(atob('{b64}'));\n", encoding="utf-8")
    return dest


def pct(c, n):
    return f"{100*c/n:.0f}% ({c}/{n})" if n else "n/a"


def main():
    pkgs = [d for d in sorted(MAL.iterdir()) if d.is_dir()] if MAL.exists() else []
    if not pkgs:
        print("Run dataset/make_sample_dataset.py first.")
        sys.exit(0)

    print("=" * 60)
    print(" PART A - Ablation (recall on the malicious set)")
    print("=" * 60)
    configs = [
        ("keywords only", dict(enabled_rules={"install_hook", "network",
         "credential_access", "shell_exec", "filesystem_write"},
         use_entropy=False, use_combos=False)),
        ("+ obfuscation rule", dict(enabled_rules=None,
         use_entropy=False, use_combos=False)),
        ("+ entropy", dict(enabled_rules=None, use_entropy=True, use_combos=False)),
        ("+ combos (full)", FULL),
    ]
    for label, cfg in configs:
        c, n = recall(pkgs, **cfg)
        print(f"  {label:22} recall = {pct(c, n)}")

    print("\n" + "=" * 60)
    print(" PART B - Evasion (obfuscated payloads)")
    print("=" * 60)
    sandbox = Path(tempfile.mkdtemp(prefix="evasion_"))
    try:
        obf = [obfuscate_into(p, sandbox / p.name) for p in pkgs]
        no, nn = recall(pkgs, **NAIVE)
        nob, _ = recall(obf, **NAIVE)
        fo, _ = recall(pkgs, **FULL)
        fob, _ = recall(obf, **FULL)
        print(f"  {'':22}{'original':>16}{'obfuscated':>16}")
        print(f"  {'naive (keywords)':22}{pct(no, nn):>16}{pct(nob, nn):>16}")
        print(f"  {'full (our scanner)':22}{pct(fo, nn):>16}{pct(fob, nn):>16}")
        print("\n  Reading: obfuscation collapses the naive detector, but the")
        print("  full scanner keeps detecting via obfuscation + entropy signals.")
    finally:
        shutil.rmtree(sandbox, ignore_errors=True)


if __name__ == "__main__":
    main()

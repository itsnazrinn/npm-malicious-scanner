#!/usr/bin/env python3
"""
npm_scanner.py - "Detecting Malicious Install Scripts in npm"

Statically analyses an npm package WITHOUT installing it:
  - inspects install hooks in package.json
  - searches scripts/.js files for suspicious patterns (see rules.py)
  - scores each finding and sums a risk score
  - returns a MALICIOUS / clean verdict

Usage:
  python npm_scanner.py <package_dir>
  python npm_scanner.py <packages_dir> --batch
  python npm_scanner.py <dir> --batch --json results/report.json
  python npm_scanner.py <dir> --batch --pretty
"""

import argparse
import json
import math
import re
import sys
from collections import Counter
from pathlib import Path

# Work both as a module (scanner.rules) and when run directly (rules)
try:
    from .rules import RULES, RISK_THRESHOLD, ENTROPY, COMBOS
except ImportError:
    from rules import RULES, RISK_THRESHOLD, ENTROPY, COMBOS

CODE_EXTS = {".js", ".cjs", ".mjs", ".ts"}

# Matches 'single', "double" and `template` string literals
STRING_LITERAL = re.compile(r"'([^'\\]{8,})'|\"([^\"\\]{8,})\"|`([^`\\]{8,})`")


def shannon_entropy(s: str) -> float:
    """Bits per character. High values indicate random/encoded data."""
    if not s:
        return 0.0
    counts = Counter(s)
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


ENCODED_CHARS = re.compile(r"[A-Za-z0-9+/=_\-]")


def looks_encoded(s: str) -> bool:
    """True if the string looks like encoded data, not natural language."""
    if " " in s:            # encoded blobs have no spaces
        return False
    enc = sum(1 for c in s if ENCODED_CHARS.match(c))
    return (enc / len(s)) >= 0.95   # almost all chars from base64/hex alphabet


def entropy_finding(code_text: str):
    """Flags the highest-entropy encoded-looking string literal above threshold."""
    worst = 0.0
    for m in STRING_LITERAL.finditer(code_text or ""):
        literal = next(g for g in m.groups() if g is not None)
        if len(literal) >= ENTROPY["min_len"] and looks_encoded(literal):
            e = shannon_entropy(literal)
            if e > worst:
                worst = e
    if worst >= ENTROPY["min_entropy"]:
        return {
            "rule": ENTROPY["id"],
            "desc": ENTROPY["desc"],
            "weight": ENTROPY["weight"],
            "hits": 1,
            "max_entropy": round(worst, 2),
        }
    return None

# ANSI colors (supported by Windows 10+ cmd/PowerShell)
RED = "\033[91m"
GREEN = "\033[92m"
YELLOW = "\033[93m"
BOLD = "\033[1m"
DIM = "\033[2m"
RESET = "\033[0m"


def print_pretty(reports):
    """Readable, colored terminal output."""
    try:
        import os
        os.system("")  # enables ANSI colors on Windows
    except Exception:
        pass
    print(f"\n{BOLD}  npm Install Script Scanner - results{RESET}")
    print(f"{DIM}  (packages are analysed statically, WITHOUT installing){RESET}\n")
    for r in reports:
        if r["verdict"] == "MALICIOUS":
            badge = f"{RED}{BOLD}MALICIOUS{RESET}"
        else:
            badge = f"{GREEN}{BOLD}CLEAN{RESET}"
        bar_len = min(r["risk_score"] // 5, 20)
        bar = ("#" * bar_len).ljust(20, ".")
        color = RED if r["verdict"] == "MALICIOUS" else GREEN
        print(f"  [{badge}]  {BOLD}{r['package']}{RESET}")
        print(f"    risk: {color}{bar}{RESET} {r['risk_score']}/100")
        for f in r["findings"]:
            print(f"      {YELLOW}-{RESET} {f['desc']} {DIM}(+{f['weight']}){RESET}")
        print()


def read_package_json(pkg_dir: Path):
    pj = pkg_dir / "package.json"
    if not pj.exists():
        return None
    try:
        return json.loads(pj.read_text(encoding="utf-8", errors="ignore"))
    except json.JSONDecodeError:
        return None


def collect_code(pkg_dir: Path, max_files: int = 300) -> str:
    chunks = []
    count = 0
    for f in pkg_dir.rglob("*"):
        if count >= max_files:
            break
        if f.is_file() and f.suffix in CODE_EXTS:
            chunks.append(f.read_text(encoding="utf-8", errors="ignore"))
            count += 1
    return "\n".join(chunks)


def scan_package(pkg_dir: Path, enabled_rules=None,
                 use_entropy=True, use_combos=True) -> dict:
    """Scan a package. The optional flags switch heuristics off, which the
    evasion/ablation study uses to measure each heuristic's contribution.
      enabled_rules: set of RULE ids to apply (None = all)
      use_entropy  : apply the Shannon-entropy heuristic
      use_combos   : apply combination heuristics (e.g. exfil_combo)
    """
    findings = []
    score = 0

    pj = read_package_json(pkg_dir)
    scripts_text = ""
    if pj and isinstance(pj.get("scripts"), dict):
        scripts_text = " ".join(f"{k} {v}" for k, v in pj["scripts"].items())

    code_text = collect_code(pkg_dir)

    for rule in RULES:
        if enabled_rules is not None and rule["id"] not in enabled_rules:
            continue
        target = scripts_text if rule["scope"] == "package_json_scripts" else code_text
        matches = rule["regex"].findall(target or "")
        if matches:
            score += rule["weight"]
            findings.append({
                "rule": rule["id"],
                "desc": rule["desc"],
                "weight": rule["weight"],
                "hits": len(matches),
            })

    # Entropy-based obfuscation detection (beyond the keyword rules)
    if use_entropy:
        ef = entropy_finding(code_text)
        if ef:
            score += ef["weight"]
            findings.append(ef)

    # Combination heuristics (e.g. credential access + network = exfiltration)
    if use_combos:
        triggered = {f["rule"] for f in findings}
        for combo in COMBOS:
            if set(combo["requires"]).issubset(triggered):
                score += combo["weight"]
                findings.append({
                    "rule": combo["id"],
                    "desc": combo["desc"],
                    "weight": combo["weight"],
                    "hits": 1,
                })

    return {
        "package": pkg_dir.name,
        "risk_score": score,
        "verdict": "MALICIOUS" if score >= RISK_THRESHOLD else "clean",
        "findings": findings,
    }


def to_sarif(reports):
    """Convert reports to SARIF 2.1.0 (GitHub code-scanning format)."""
    rule_ids = sorted({f["rule"] for r in reports for f in r["findings"]})
    results = []
    for r in reports:
        for f in r["findings"]:
            results.append({
                "ruleId": f["rule"],
                "level": "error" if r["verdict"] == "MALICIOUS" else "warning",
                "message": {"text": f"{f['desc']} (risk {r['risk_score']}/100)"},
                "locations": [{
                    "physicalLocation": {
                        "artifactLocation": {"uri": f"{r['package']}/package.json"}
                    }
                }],
            })
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": "npm-malicious-scanner",
                "informationUri": "https://github.com/",
                "version": "1.0.0",
                "rules": [{"id": rid} for rid in rule_ids],
            }},
            "results": results,
        }],
    }


def main():
    ap = argparse.ArgumentParser(description="npm malicious install script scanner")
    ap.add_argument("path", help="A package dir, or (with --batch) a dir of packages")
    ap.add_argument("--batch", action="store_true", help="Scan each sub-directory")
    ap.add_argument("--json", metavar="FILE", help="Write the result to a JSON file")
    ap.add_argument("--sarif", metavar="FILE", help="Write SARIF 2.1.0 (code scanning)")
    ap.add_argument("--pretty", action="store_true", help="Colored, readable output")
    args = ap.parse_args()

    root = Path(args.path)
    if not root.exists():
        print(f"Path not found: {root}", file=sys.stderr)
        sys.exit(1)

    if args.batch:
        reports = [scan_package(d) for d in sorted(root.iterdir()) if d.is_dir()]
    else:
        reports = [scan_package(root)]

    out = json.dumps(reports, indent=2, ensure_ascii=False)
    if args.json:
        Path(args.json).parent.mkdir(parents=True, exist_ok=True)
        Path(args.json).write_text(out, encoding="utf-8")
        print(f"Report written: {args.json}")
    if args.sarif:
        Path(args.sarif).parent.mkdir(parents=True, exist_ok=True)
        sarif = json.dumps(to_sarif(reports), indent=2)
        Path(args.sarif).write_text(sarif, encoding="utf-8")
        print(f"SARIF written: {args.sarif}")
    if args.pretty:
        print_pretty(reports)
    else:
        print(out)


if __name__ == "__main__":
    main()

#!/usr/bin/env bash
# ============================================================
#  THREE-ACT LIVE DEMO
#  "Detecting Malicious Install Scripts in npm"
#
#  Run from the repo root:   bash demo/run_demo.sh
# ============================================================
set -e
cd "$(dirname "$0")/.."

line() { printf '\n%s\n' "------------------------------------------------------------"; }

line
echo "ACT 1 - The attack is invisible"
echo "Scanning the benign 'malicious-sample' package (NOT installed):"
line
python3 scanner/npm_scanner.py demo/malicious-sample

line
echo "ACT 2 - Defense: the scanner catches it without installing"
echo "Above: verdict=MALICIOUS, risk_score=95 - reasons are listed."
echo "For contrast, a legitimate package:"
line
python3 scanner/npm_scanner.py demo/clean-sample

line
echo "ACT 3 - Evasion: same behaviour, obfuscated"
echo "The network/credential/shell keywords are hidden."
line
python3 scanner/npm_scanner.py demo/obfuscated-sample

line
echo "CONCLUSION:"
echo "  * obfuscated-sample scored only install_hook(30) + obfuscation(25) = 55."
echo "  * Without the obfuscation heuristic -> 30 -> 'clean' -> MISSED."
echo "  * So keyword matching alone is not enough;"
echo "    detecting obfuscation improves robustness."
line

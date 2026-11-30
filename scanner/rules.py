"""
rules.py - Static analysis heuristics.

Each rule detects one suspicious behaviour. Add or edit rules here; the
scanner applies all of them automatically. Weights are calibrated
empirically (see evaluation/evaluate.py).

scope:
  "package_json_scripts" -> searched only in package.json "scripts"
  "code"                 -> searched in the package's .js/.cjs/.mjs/.ts files
"""

import re

RULES = [
    {
        "id": "install_hook",
        "weight": 30,
        "regex": re.compile(r"\b(pre|post)?install\b", re.IGNORECASE),
        "desc": "Install hook present (preinstall/postinstall/install)",
        "scope": "package_json_scripts",
    },
    {
        "id": "obfuscation",
        "weight": 25,
        "regex": re.compile(
            r"(eval\s*\(|new\s+Function\s*\(|Function\s*\(['\"]|atob\s*\(|"
            r"Buffer\.from\s*\([^)]*['\"]base64['\"]|\\x[0-9a-fA-F]{2}|"
            r"_0x[0-9a-fA-F]{4,}|String\.fromCharCode)"
        ),
        "desc": "Obfuscation marker (eval/Function/base64/hex/charcode)",
        "scope": "code",
    },
    {
        "id": "network",
        "weight": 25,
        "regex": re.compile(
            r"(require\(['\"]https?['\"]\)|require\(['\"]dns['\"]\)|"
            r"\bcurl\b|\bwget\b|https?://|\b\d{1,3}(?:\.\d{1,3}){3}\b|"
            r"fetch\s*\(|axios\.|net\.connect)"
        ),
        "desc": "Network call (http/dns/curl/wget/IP/fetch)",
        "scope": "code",
    },
    {
        "id": "credential_access",
        "weight": 20,
        "regex": re.compile(
            r"(\.npmrc|\.env\b|\.ssh|id_rsa|process\.env|os\.homedir|"
            r"AWS_ACCESS|AWS_SECRET|GITHUB_TOKEN|NPM_TOKEN|HOME\b)"
        ),
        "desc": "Credential/environment access (.npmrc/.env/.ssh/env vars)",
        "scope": "code",
    },
    {
        "id": "shell_exec",
        "weight": 20,
        "regex": re.compile(
            r"(require\(['\"]child_process['\"]\)|child_process|"
            r"\bexecSync\b|\bexec\s*\(|\bspawnSync\b|\bspawn\s*\()"
        ),
        "desc": "Shell execution (child_process/exec/spawn)",
        "scope": "code",
    },
    {
        "id": "filesystem_write",
        "weight": 10,
        "regex": re.compile(
            r"(fs\.writeFile|fs\.appendFile|fs\.createWriteStream|"
            r"fs\.unlink|fs\.rmSync)"
        ),
        "desc": "Filesystem modification (write/unlink)",
        "scope": "code",
    },
]

# Entropy-based detection (not a regex): flags long, high-entropy string
# literals, which usually indicate encoded/obfuscated payloads (base64, hex,
# packed data). This generalises beyond the keyword list in RULES.
ENTROPY = {
    "id": "high_entropy_string",
    "weight": 20,
    "desc": "High-entropy string literal (likely encoded/obfuscated payload)",
    "min_len": 24,        # ignore short strings
    "min_entropy": 4.0,   # bits per character (base64 ~4.5-6, English ~3-4)
}

# Combination heuristics: some behaviours are only strongly suspicious together.
# Reading secrets AND making network calls is a hallmark of exfiltration, even
# without an install hook - this catches runtime-only data theft.
COMBOS = [
    {
        "id": "exfil_combo",
        "weight": 20,
        "requires": ["credential_access", "network"],
        "desc": "Exfiltration pattern (reads secrets AND sends over network)",
    },
]

# Score at or above this is flagged MALICIOUS. Tuned via evaluate.py.
RISK_THRESHOLD = 50

# Live Demo Guide

Run everything from the repo root. All payloads are harmless; tokens are fake
and nothing leaves your machine (see `docs/ETHICS.md`).

## Headline demo: live attacker panel (most impressive)

This shows a credential being "stolen" and appearing live on an attacker's
control panel, then caught by the scanner. Two terminals:

**Terminal 1 - the attacker's panel:**
```bash
python demo/attacker_server.py
```
Open **http://127.0.0.1:8777** in a browser. It shows an empty monitor
("waiting for victims...").

**Terminal 2 - the victim installs a package:**
```bash
python demo/run_victim.py
```
This runs `npm install` on `victim-pkg`; its postinstall fires automatically,
reads a FAKE token and sends it to the panel. Switch to the browser: the stolen
token appears live in the table. The same terminal then runs the scanner, which
flags `victim-pkg` as MALICIOUS (risk 75) - it would have caught it before install.

> Everything runs on 127.0.0.1 with a fake token. Nothing real is stolen.

## Single-terminal version (no browser)

```bash
python demo/capture_demo.py
```
Shows the same read -> send -> capture loop in one script.

---

# Scanner-only demo (3 acts)

Nothing is installed; no package code runs.

```bash
bash demo/run_demo.sh
```

Or run each act manually:

## Act 1 — The attack is invisible
```bash
python3 scanner/npm_scanner.py demo/malicious-sample
```
Point out: the package has a `postinstall` hook that would run **automatically**
on `npm install`. The scanner flags it *before* any install — `risk_score = 95`,
verdict `MALICIOUS`.

## Act 2 — Detection explains itself
The report lists *why*: `install_hook`, `network`, `credential_access`,
`shell_exec`. For contrast, scan a legitimate package:
```bash
python3 scanner/npm_scanner.py demo/clean-sample
```
It has a harmless `postinstall` and stays `clean` (score 30, below threshold) —
showing the tool does not flag every install hook.

## Act 3 — Evasion (the key moment)
```bash
python3 scanner/npm_scanner.py demo/obfuscated-sample
```
Same behaviour as Act 1, but the network/shell/credential keywords are hidden
with `String.fromCharCode`. Result: `risk_score = 55`, still `MALICIOUS` — but
only because of the **obfuscation heuristic**.

**Talking point:** without that heuristic the score would be just 30 (`clean`)
— the package would slip through. Keyword matching alone is not enough;
detecting obfuscation itself is what restores coverage.

## Suggested framing for the audience
- Act 1 → "how easy the attack is"
- Act 2 → "how we catch it, transparently"
- Act 3 → "how an attacker adapts, and how we respond" → leads into the
  evasion-resistance results in the paper.

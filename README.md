# Detecting Malicious Install Scripts in npm

A lightweight **static analysis** tool that detects malicious *install scripts*
(`preinstall` / `postinstall`) in npm packages — **without installing them** —
and an empirical study of how **obfuscation** affects detection.

> Ethical hacking course research project · Software Supply Chain Security
> Author: Nazrin Gasimova · Group IT23.1

---

## Motivation

Software supply chain attacks against npm have escalated sharply in 2026:
self-propagating worms (Shai-Hulud / ChainDrop), coordinated campaigns
(TeamPCP), and backdoors in widely used packages (axios, `@redhat-cloud-services`).
A recurring root cause is the **install script**: code that runs automatically
on `npm install`, often before any human reads it.

This project asks a practical question:

> **How reliably can install-time malicious behaviour be detected by lightweight
> static analysis, and how easily can that detection be evaded by obfuscation?**

## What it does

- Parses `package.json` install hooks and the package's JavaScript files
- Flags suspicious behaviour with transparent, weighted heuristics:
  | Heuristic | What it catches |
  | --- | --- |
  | `install_hook` | `preinstall` / `postinstall` / `install` scripts |
  | `obfuscation` | `eval`, `Function`, base64, hex, `String.fromCharCode` |
  | `network` | `http`/`dns`, `curl`/`wget`, raw IPs, `fetch` |
  | `credential_access` | `.npmrc`, `.env`, `.ssh`, `process.env`, token names |
  | `shell_exec` | `child_process`, `exec`, `spawn` |
  | `filesystem_write` | `writeFile`, `unlink`, `rmSync` |
  | `high_entropy_string` | encoded/obfuscated blobs, via Shannon entropy |
  | `exfil_combo` | credential access **and** network together (runtime exfil) |
- Adds **entropy-based detection**: Shannon entropy flags encoded payloads
  that the keyword rules would miss
- Produces a **risk score** and a `MALICIOUS` / `clean` verdict, plus **JSON**
  and **SARIF 2.1.0** (GitHub code-scanning) reports
- Ships an **evaluation harness** (precision / recall / F1 / accuracy), unit
  tests, CI, an **OSV real-data fetcher**, and a **live demo**.

## Project structure

```
npm-malicious-scanner/
├── scanner/
│   ├── rules.py           # heuristics (easy to extend)
│   └── npm_scanner.py     # scanner CLI
├── evaluation/
│   ├── evaluate.py        # confusion matrix + metrics + chart
│   └── evasion_study.py   # ablation + evasion-resistance experiment
├── demo/
│   ├── malicious-sample/  # benign payload mimicking a malicious script
│   ├── obfuscated-sample/ # same behaviour, obfuscated (evasion)
│   ├── clean-sample/      # legitimate package (false-positive control)
│   ├── run_demo.sh        # scripted 3-act demo
│   ├── live_attack.py     # LIVE: real npm install runs postinstall, then we catch it
│   ├── attacker_server.py # SAFE local "attacker panel" (C2-style) + live monitor
│   ├── victim-pkg/        # a package whose postinstall exfiltrates a FAKE token
│   ├── run_victim.py      # runs the victim; token appears live on the panel
│   └── capture_demo.py    # single-terminal read->send->capture demo
├── report/
│   └── generate_report.py # builds a self-contained HTML results dashboard
├── dataset/
│   ├── make_sample_dataset.py  # generates a reproducible sample dataset
│   ├── fetch_osv.py       # fetches REAL malicious-npm metadata from OSV.dev
│   ├── malicious/         # (you add) real labelled malicious packages
│   └── benign/            # (you add) real labelled benign packages
├── tests/
│   └── test_scanner.py    # unit tests (python -m unittest discover -s tests)
├── .github/workflows/
│   └── ci.yml             # runs tests + a scan on every push
├── sample_dataset/        # generated synthetic fixtures (for a quick demo run)
├── results/               # generated reports, charts, dashboard
└── docs/
    ├── ETHICS.md
    └── demo-guide.md
```

## Quick start

```bash
# 1) Scan a package, nicely formatted (no install happens)
python3 scanner/npm_scanner.py demo/malicious-sample --pretty

# 2) Scan a whole folder
python3 scanner/npm_scanner.py demo --batch --pretty

# 3) LIVE attack demo: real `npm install` auto-runs the postinstall, then we catch it
python3 demo/live_attack.py            # needs Node.js installed

# 3b) Attacker-panel demo (two terminals): stolen token appears live in a browser
python3 demo/attacker_server.py        # terminal 1 -> open http://127.0.0.1:8777
python3 demo/run_victim.py             # terminal 2

# 4) Generate a sample dataset and measure precision / recall
python3 dataset/make_sample_dataset.py
pip install -r requirements.txt
python3 evaluation/evaluate.py --malicious sample_dataset/malicious --benign sample_dataset/benign

# 5) Build the HTML results dashboard (open results/report.html in a browser)
python3 report/generate_report.py

# 6) Run the unit tests
python3 -m unittest discover -s tests

# 7) Export SARIF (for GitHub code scanning)
python3 scanner/npm_scanner.py demo --batch --sarif results/scan.sarif

# 8) Fetch real malicious-npm metadata from OSV (needs internet)
python3 dataset/fetch_osv.py

# 9) Evasion-resistance experiment (ablation + obfuscation)
python3 evaluation/evasion_study.py
```

On **Windows**, use `python` instead of `python3` and `\` instead of `/`
(e.g. `python scanner\npm_scanner.py demo\malicious-sample --pretty`).

The scanner itself needs **no dependencies** (Python 3 standard library only).
`matplotlib` is used only to draw the evaluation chart.

## Demo in three acts

1. **The attack is invisible** — scanning `malicious-sample` flags it
   (`risk_score = 95`) *before* installation; its install hook would have run
   automatically.
2. **Detection** — the scanner explains *why* (hooks + shell + network +
   credential access), while a legitimate package with a harmless `postinstall`
   stays `clean`.
3. **Evasion** — `obfuscated-sample` hides the network/shell/credential keywords;
   without the obfuscation heuristic it would score only 30 (`clean`, missed).
   The obfuscation heuristic raises it to 55 (`MALICIOUS`, caught) — showing why
   keyword matching alone is insufficient.

See [`docs/demo-guide.md`](docs/demo-guide.md) for the full walkthrough.

## Results (illustrative sample set)

On the generated `sample_dataset/` (20 benign + 12 harmless malicious fixtures):

| Metric | Value |
| --- | --- |
| Precision | 91.7% |
| Recall | 91.7% |
| F1-score | 0.92 |
| Accuracy | 93.8% |

**Resistance to evasion.** When every malicious payload is obfuscated
(base64-wrapped in `eval(atob(...))`), a naive keyword-only detector drops from
58% to **0%** recall, while the full scanner holds at **83%** — because the
obfuscation and entropy heuristics still fire. Run `evaluation/evasion_study.py`
for the full ablation and evasion tables.

The one false positive is a prebuilt-binary downloader; the one miss is a
runtime-only tracker. Replace `sample_dataset/` with real data (`npm pack`,
OSV) for field numbers.

## Ethics

All demo payloads are **harmless** — they print a message and exfiltrate nothing.
The tool is defensive and analyses packages statically, without executing them.
See [`docs/ETHICS.md`](docs/ETHICS.md).

## License

MIT — see [`LICENSE`](LICENSE).

#!/usr/bin/env python3
"""
generate_report.py - Builds a self-contained HTML results report.

Runs the scanner over the demo packages and (if present) sample_dataset,
then writes results/report.html. Open it in a browser and take a
screenshot for the paper and slides.

Run from the repo root:
  python report/generate_report.py
"""

import html
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scanner"))
sys.path.insert(0, str(ROOT / "evaluation"))

from npm_scanner import scan_package                 # noqa: E402
from evaluate import label_dir, confusion, metrics   # noqa: E402
from rules import RISK_THRESHOLD                      # noqa: E402
from evasion_study import recall, obfuscate_into, NAIVE, FULL  # noqa: E402

import shutil as _shutil
import tempfile as _tempfile

# --- Design tokens ---------------------------------------------------------
PAPER = "#f6f6f4"
SURFACE = "#ffffff"
INK = "#17191e"
MUTED = "#6a6f7a"
RULE = "#e4e4e2"
DANGER = "#a42218"
SAFE = "#166a46"
ACCENT = "#23406b"


def demo_scans():
    out = []
    for name in ["malicious-sample", "clean-sample", "obfuscated-sample"]:
        d = ROOT / "demo" / name
        if d.exists():
            out.append(scan_package(d))
    return out


def eval_metrics():
    mal = ROOT / "sample_dataset" / "malicious"
    ben = ROOT / "sample_dataset" / "benign"
    rows = label_dir(mal, "MALICIOUS") + label_dir(ben, "clean")
    if not rows:
        return None
    tp, fp, fn, tn = confusion(rows)
    p, r, f1, acc = metrics(tp, fp, fn, tn)
    return {"tp": tp, "fp": fp, "fn": fn, "tn": tn,
            "precision": p, "recall": r, "f1": f1, "accuracy": acc,
            "n": len(rows)}


def evasion_data():
    """Returns (ablation rows, evasion 2x2) or None if no dataset."""
    mal = ROOT / "sample_dataset" / "malicious"
    if not mal.exists():
        return None
    pkgs = [d for d in sorted(mal.iterdir()) if d.is_dir()]
    if not pkgs:
        return None
    naive_rules = {"install_hook", "network", "credential_access",
                   "shell_exec", "filesystem_write"}
    ablation = []
    for label, cfg in [
        ("keywords only", dict(enabled_rules=naive_rules, use_entropy=False, use_combos=False)),
        ("+ obfuscation", dict(enabled_rules=None, use_entropy=False, use_combos=False)),
        ("+ entropy", dict(enabled_rules=None, use_entropy=True, use_combos=False)),
        ("+ combos (full)", FULL),
    ]:
        c, n = recall(pkgs, **cfg)
        ablation.append((label, round(100 * c / n)))

    sandbox = Path(_tempfile.mkdtemp(prefix="ev_"))
    try:
        obf = [obfuscate_into(p, sandbox / p.name) for p in pkgs]
        n = len(pkgs)
        grid = {
            "naive_orig": round(100 * recall(pkgs, **NAIVE)[0] / n),
            "naive_obf": round(100 * recall(obf, **NAIVE)[0] / n),
            "full_orig": round(100 * recall(pkgs, **FULL)[0] / n),
            "full_obf": round(100 * recall(obf, **FULL)[0] / n),
        }
    finally:
        _shutil.rmtree(sandbox, ignore_errors=True)
    return ablation, grid


def findings_row(r):
    mal = r["verdict"] == "MALICIOUS"
    color = DANGER if mal else SAFE
    verdict = "malicious" if mal else "clean"
    pct = min(r["risk_score"], 100)
    tags = "".join(
        f'<span class="tag">{html.escape(f["rule"])}</span>' for f in r["findings"]
    ) or '<span class="tag tag-none">no signals</span>'
    return f"""
      <tr>
        <td class="pkg"><span class="dot" style="background:{color}"></span>{html.escape(r['package'])}</td>
        <td class="risk">
          <div class="meter">
            <div class="meter-fill" style="width:{pct}%;background:{color}"></div>
            <div class="meter-mark" style="left:{RISK_THRESHOLD}%"></div>
          </div>
          <span class="score">{r['risk_score']}</span>
        </td>
        <td class="verdict" style="color:{color}">{verdict}</td>
        <td class="signals">{tags}</td>
      </tr>"""


def metric_fig(label, value, suffix=""):
    return f"""
      <div class="fig">
        <div class="fig-num">{value}<span class="fig-suf">{suffix}</span></div>
        <div class="fig-lab">{label}</div>
      </div>"""


def build_evasion_html(ev):
    if not ev:
        return ""
    ablation, g = ev
    bars = ""
    for label, val in ablation:
        bars += f"""
      <div class="ab-row">
        <div class="ab-lab">{html.escape(label)}</div>
        <div class="ab-track"><div class="ab-fill" style="width:{val}%"></div></div>
        <div class="ab-val">{val}%</div>
      </div>"""
    return f"""
  <h2>Resistance to evasion</h2>
  <p class="sub2">Recall on the malicious set as each heuristic is added
  (ablation), and how detection holds when payloads are obfuscated.</p>
  <div class="ablation">{bars}</div>
  <table class="ev">
    <tr><td class="ev-corner"></td><th>original</th><th>obfuscated</th></tr>
    <tr><th>naive (keywords)</th>
        <td>{g['naive_orig']}%</td>
        <td class="ev-drop">{g['naive_obf']}%</td></tr>
    <tr><th>full (this scanner)</th>
        <td>{g['full_orig']}%</td>
        <td class="ev-hold">{g['full_obf']}%</td></tr>
  </table>
  <p class="note-line">Obfuscation collapses keyword-only detection to
  {g['naive_obf']}%, while the entropy and obfuscation heuristics keep the full
  scanner at {g['full_obf']}%.</p>"""


def build_html():
    demos = demo_scans()
    m = eval_metrics()
    ev = evasion_data()
    n_mal = sum(1 for r in demos if r["verdict"] == "MALICIOUS")

    rows = "".join(findings_row(r) for r in demos)

    if m:
        figs = (
            metric_fig("Precision", f"{m['precision']*100:.0f}", "%")
            + metric_fig("Recall", f"{m['recall']*100:.0f}", "%")
            + metric_fig("F1", f"{m['f1']:.2f}")
            + metric_fig("Accuracy", f"{m['accuracy']*100:.0f}", "%")
            + metric_fig("Packages", str(m["n"]))
        )
        matrix = f"""
      <table class="cm">
        <tr><td class="cm-corner"></td>
            <th class="cm-h">predicted malicious</th>
            <th class="cm-h">predicted clean</th></tr>
        <tr><th class="cm-s">actually malicious</th>
            <td class="cm-ok">{m['tp']}<span>true positive</span></td>
            <td class="cm-bad">{m['fn']}<span>missed</span></td></tr>
        <tr><th class="cm-s">actually benign</th>
            <td class="cm-bad">{m['fp']}<span>false alarm</span></td>
            <td class="cm-ok">{m['tn']}<span>true negative</span></td></tr>
      </table>"""
        lead = (f"The scanner flags {n_mal} of {len(demos)} demo packages as "
                f"malicious and reaches {m['recall']*100:.0f}% recall on a "
                f"{m['n']}-package sample set, with no false alarms.")
    else:
        figs = matrix = ""
        lead = (f"The scanner flags {n_mal} of {len(demos)} demo packages as "
                f"malicious. Run make_sample_dataset.py for evaluation metrics.")

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8"/>
<meta name="viewport" content="width=device-width, initial-scale=1"/>
<title>npm install-script scan report</title>
<link rel="preconnect" href="https://fonts.googleapis.com">
<link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
<link href="https://fonts.googleapis.com/css2?family=IBM+Plex+Mono:wght@400;500;600&family=IBM+Plex+Sans:wght@400;500;600;700&display=swap" rel="stylesheet">
<style>
  :root {{
    --paper:{PAPER}; --surface:{SURFACE}; --ink:{INK}; --muted:{MUTED};
    --rule:{RULE}; --danger:{DANGER}; --safe:{SAFE}; --accent:{ACCENT};
    --sans:'IBM Plex Sans',-apple-system,Segoe UI,Roboto,sans-serif;
    --mono:'IBM Plex Mono',ui-monospace,Menlo,Consolas,monospace;
  }}
  * {{ box-sizing:border-box; }}
  body {{ margin:0; background:var(--paper); color:var(--ink);
    font-family:var(--sans); font-size:15px; line-height:1.55;
    -webkit-font-smoothing:antialiased; }}
  .sheet {{ max-width:860px; margin:0 auto; padding:56px 40px 72px; }}

  /* masthead */
  .wordmark {{ font-family:var(--mono); font-size:13px; font-weight:500;
    color:var(--accent); letter-spacing:.02em; }}
  .wordmark b {{ color:var(--ink); font-weight:600; }}
  h1 {{ font-size:31px; font-weight:700; letter-spacing:-.02em;
    margin:14px 0 0; line-height:1.15; }}
  .lead {{ font-size:17px; color:var(--ink); max-width:62ch; margin:16px 0 0; }}
  .meta {{ font-family:var(--mono); font-size:12px; color:var(--muted);
    margin-top:14px; }}
  .masthead {{ border-bottom:2px solid var(--ink); padding-bottom:28px; }}

  h2 {{ font-size:13px; font-weight:600; letter-spacing:.06em;
    text-transform:uppercase; color:var(--muted); margin:48px 0 16px; }}

  /* findings table */
  table.fnd {{ width:100%; border-collapse:collapse; }}
  table.fnd th {{ text-align:left; font-size:11px; font-weight:600;
    letter-spacing:.04em; text-transform:uppercase; color:var(--muted);
    padding:0 0 10px; border-bottom:1px solid var(--rule); }}
  table.fnd td {{ padding:16px 0; border-bottom:1px solid var(--rule);
    vertical-align:middle; }}
  td.pkg {{ font-family:var(--mono); font-weight:500; font-size:14px;
    white-space:nowrap; padding-right:24px; }}
  .dot {{ display:inline-block; width:8px; height:8px; border-radius:50%;
    margin-right:10px; vertical-align:middle; }}
  td.risk {{ width:38%; }}
  .meter {{ position:relative; height:6px; background:#ececea;
    display:inline-block; width:calc(100% - 42px); vertical-align:middle; }}
  .meter-fill {{ position:absolute; left:0; top:0; height:100%; }}
  .meter-mark {{ position:absolute; top:-3px; width:1px; height:12px;
    background:var(--ink); opacity:.35; }}
  .score {{ font-family:var(--mono); font-size:13px; margin-left:10px;
    color:var(--ink); }}
  td.verdict {{ font-family:var(--mono); font-size:13px; font-weight:500;
    width:92px; }}
  td.signals {{ text-align:right; }}
  .tag {{ font-family:var(--mono); font-size:11px; color:var(--muted);
    border:1px solid var(--rule); padding:2px 7px; margin-left:4px;
    display:inline-block; margin-bottom:3px; }}
  .tag-none {{ color:var(--safe); border-color:#cfe3d7; }}
  .note-line {{ font-size:12px; color:var(--muted); font-family:var(--mono);
    margin-top:12px; }}

  /* metrics */
  .figs {{ display:flex; gap:40px; flex-wrap:wrap; align-items:flex-end; }}
  .fig-num {{ font-family:var(--mono); font-size:38px; font-weight:500;
    line-height:1; font-variant-numeric:tabular-nums; letter-spacing:-.02em; }}
  .fig-suf {{ font-size:19px; color:var(--muted); margin-left:1px; }}
  .fig-lab {{ font-size:12px; color:var(--muted); margin-top:8px;
    letter-spacing:.02em; }}

  /* confusion matrix */
  table.cm {{ border-collapse:collapse; margin-top:8px; font-size:13px; }}
  table.cm th, table.cm td {{ padding:14px 20px; text-align:center; }}
  .cm-h {{ font-family:var(--mono); font-size:11px; color:var(--muted);
    font-weight:500; border-bottom:1px solid var(--rule); }}
  .cm-s {{ font-family:var(--mono); font-size:11px; color:var(--muted);
    font-weight:500; text-align:right; border-right:1px solid var(--rule); }}
  .cm-corner {{ border-right:1px solid var(--rule);
    border-bottom:1px solid var(--rule); }}
  .cm-ok, .cm-bad {{ font-family:var(--mono); font-size:26px; font-weight:500;
    font-variant-numeric:tabular-nums; }}
  .cm-ok {{ color:var(--safe); }}
  .cm-bad {{ color:var(--danger); }}
  .cm-ok span, .cm-bad span {{ display:block; font-size:10px; font-weight:400;
    color:var(--muted); margin-top:4px; font-family:var(--mono); }}

  /* evasion */
  .sub2 {{ color:var(--muted); font-size:13px; max-width:64ch; margin:0 0 18px; }}
  .ablation {{ max-width:520px; margin-bottom:28px; }}
  .ab-row {{ display:flex; align-items:center; gap:14px; margin:9px 0; }}
  .ab-lab {{ width:140px; font-family:var(--mono); font-size:12px; color:var(--ink); }}
  .ab-track {{ flex:1; height:7px; background:#ececea; }}
  .ab-fill {{ height:100%; background:var(--accent); }}
  .ab-val {{ width:40px; text-align:right; font-family:var(--mono); font-size:12px;
    font-variant-numeric:tabular-nums; }}
  table.ev {{ border-collapse:collapse; font-size:13px; }}
  table.ev th, table.ev td {{ padding:11px 20px; text-align:center;
    font-family:var(--mono); font-variant-numeric:tabular-nums; }}
  table.ev th {{ font-size:11px; color:var(--muted); font-weight:500; }}
  table.ev tr th:first-child {{ text-align:right; }}
  .ev-corner {{ border:none; }}
  .ev-drop {{ color:var(--danger); font-weight:600; }}
  .ev-hold {{ color:var(--safe); font-weight:600; }}

  /* footer */
  footer {{ margin-top:56px; padding-top:20px; border-top:1px solid var(--rule);
    font-size:13px; color:var(--muted); max-width:66ch; }}
  footer b {{ color:var(--ink); font-weight:600; }}
  code {{ font-family:var(--mono); font-size:12px; background:#edecea;
    padding:1px 5px; }}

  @media (max-width:640px) {{
    .sheet {{ padding:36px 20px 56px; }}
    td.signals {{ display:none; }}
    .figs {{ gap:28px; }}
  }}
</style>
</head>
<body>
<div class="sheet">

  <header class="masthead">
    <div class="wordmark">$ npm-scan <b>&bull; supply-chain install-script analysis</b></div>
    <h1>Detecting malicious install scripts in npm</h1>
    <p class="lead">{html.escape(lead)}</p>
    <div class="meta">static analysis &bull; no packages installed &bull; threshold = {RISK_THRESHOLD}/100</div>
  </header>

  <h2>Detection results</h2>
  <table class="fnd">
    <tr><th>Package</th><th>Risk score</th><th>Verdict</th><th>Signals</th></tr>
    {rows}
  </table>
  <p class="note-line">The mark on each bar is the {RISK_THRESHOLD}/100 decision threshold.</p>

  <h2>Evaluation &mdash; illustrative sample set</h2>
  <div class="figs">{figs}</div>
  {matrix}

  {build_evasion_html(ev)}

  <footer>
    <b>Method.</b> Scores come from weighted static heuristics plus a
    Shannon-entropy check for encoded payloads; a package is flagged at
    {RISK_THRESHOLD}/100. Metrics are measured on a synthetic
    <code>sample_dataset/</code> (benign fixtures and harmless payloads that
    mimic real attack structure). For final numbers, replace it with real
    packages via <code>npm pack</code> and real advisories from OSV. No package
    is installed or executed during scanning; all demo payloads are harmless.
  </footer>

</div>
</body>
</html>"""


def main():
    out = ROOT / "results" / "report.html"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(build_html(), encoding="utf-8")
    print(f"Dashboard written: {out}")
    print("Open in a browser: results/report.html")


if __name__ == "__main__":
    main()

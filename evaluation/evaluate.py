#!/usr/bin/env python3
"""
evaluate.py - Measures the scanner's accuracy.

Runs the scanner over a labelled dataset and computes a confusion
matrix and metrics (precision, recall, F1, accuracy). Optionally saves
a PNG chart to results/ (needs matplotlib; the HTML dashboard does not).

Expected layout:
  dataset/malicious/<pkg1>/ ...   (all expected MALICIOUS)
  dataset/benign/<pkg1>/ ...      (all expected clean)

Usage:
  python evaluation/evaluate.py
  python evaluation/evaluate.py --malicious dataset/malicious --benign dataset/benign
  python evaluation/evaluate.py --malicious demo/malicious-sample --single
"""

import argparse
import sys
from pathlib import Path

# Import the scanner
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scanner"))
from npm_scanner import scan_package  # noqa: E402


def label_dir(path: Path, expected: str):
    """Scans each package under path; returns (expected, verdict, score, name)."""
    results = []
    if not path.exists():
        return results
    subdirs = [d for d in sorted(path.iterdir()) if d.is_dir()]
    # If package.json sits directly here, treat it as a single package
    if (path / "package.json").exists() and not subdirs:
        subdirs = [path]
    for d in subdirs:
        rep = scan_package(d)
        results.append((expected, rep["verdict"], rep["risk_score"], d.name))
    return results


def confusion(rows):
    tp = fp = fn = tn = 0
    for expected, verdict, _score, _name in rows:
        pred_mal = (verdict == "MALICIOUS")
        true_mal = (expected == "MALICIOUS")
        if pred_mal and true_mal:
            tp += 1
        elif pred_mal and not true_mal:
            fp += 1
        elif not pred_mal and true_mal:
            fn += 1
        else:
            tn += 1
    return tp, fp, fn, tn


def metrics(tp, fp, fn, tn):
    precision = tp / (tp + fp) if (tp + fp) else 0.0
    recall = tp / (tp + fn) if (tp + fn) else 0.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) else 0.0
    total = tp + fp + fn + tn
    accuracy = (tp + tn) / total if total else 0.0
    return precision, recall, f1, accuracy


def save_chart(precision, recall, f1, accuracy, out_path: Path):
    try:
        import matplotlib
        matplotlib.use("Agg")
        import matplotlib.pyplot as plt
    except ImportError:
        print("matplotlib not found - skipping PNG chart "
              "(the HTML dashboard draws its own chart).")
        return
    names = ["Precision", "Recall", "F1", "Accuracy"]
    vals = [precision, recall, f1, accuracy]
    fig, ax = plt.subplots(figsize=(6, 4))
    bars = ax.bar(names, vals, color="#4C78A8")
    ax.set_ylim(0, 1.05)
    ax.set_ylabel("Value")
    ax.set_title("Scanner performance")
    for b, v in zip(bars, vals):
        ax.text(b.get_x() + b.get_width() / 2, v + 0.02, f"{v:.2f}", ha="center")
    out_path.parent.mkdir(parents=True, exist_ok=True)
    fig.tight_layout()
    fig.savefig(out_path, dpi=150)
    print(f"Chart written: {out_path}")


def main():
    ap = argparse.ArgumentParser(description="Scanner evaluation")
    ap.add_argument("--malicious", default="dataset/malicious")
    ap.add_argument("--benign", default="dataset/benign")
    ap.add_argument("--single", action="store_true",
                    help="--malicious is a single package dir")
    ap.add_argument("--chart", default="results/metrics.png")
    args = ap.parse_args()

    rows = []
    rows += label_dir(Path(args.malicious), "MALICIOUS")
    if not args.single:
        rows += label_dir(Path(args.benign), "clean")

    if not rows:
        print("Dataset is empty. Add packages to dataset/malicious/ and "
              "dataset/benign/ (see dataset/README.md).")
        sys.exit(0)

    tp, fp, fn, tn = confusion(rows)
    precision, recall, f1, accuracy = metrics(tp, fp, fn, tn)

    print("\n=== Confusion Matrix ===")
    print(f"  TP={tp}  FP={fp}")
    print(f"  FN={fn}  TN={tn}")
    print("\n=== Metrics ===")
    print(f"  Precision : {precision:.3f}")
    print(f"  Recall    : {recall:.3f}")
    print(f"  F1-score  : {f1:.3f}")
    print(f"  Accuracy  : {accuracy:.3f}")
    print(f"  Packages  : {len(rows)}")

    save_chart(precision, recall, f1, accuracy, Path(args.chart))


if __name__ == "__main__":
    main()

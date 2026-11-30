#!/usr/bin/env python3
"""
fetch_osv.py - Fetches REAL malicious-npm advisory METADATA from OSV.dev.

This downloads the public OSV advisory feed for npm and extracts the
MALICIOUS-package advisories (IDs starting with "MAL-"). It records only
METADATA (advisory id, package name, summary) - it never downloads or
executes any malicious package. Use this to cite real numbers and real
package names in the paper's threat-landscape section.

Output:
  dataset/osv_malicious.csv   (id, package, summary)
  plus a printed summary (total count, a few examples)

Usage:
  python dataset/fetch_osv.py
  python dataset/fetch_osv.py --limit 200

Requires internet access (works on your machine; standard library only).
"""

import argparse
import csv
import io
import json
import sys
import urllib.request
import zipfile
from pathlib import Path

OSV_NPM_ZIP = "https://osv-vulnerabilities.storage.googleapis.com/npm/all.zip"
OUT_CSV = Path(__file__).resolve().parent / "osv_malicious.csv"


def parse_osv_zip(data: bytes):
    """Return [(id, package, summary)] for MALICIOUS advisories in the zip."""
    rows = []
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        for name in z.namelist():
            if not name.endswith(".json"):
                continue
            try:
                adv = json.loads(z.read(name))
            except (json.JSONDecodeError, KeyError):
                continue
            adv_id = adv.get("id", "")
            # OSV marks malicious packages with IDs like "MAL-2024-1234"
            if not adv_id.startswith("MAL-"):
                continue
            summary = (adv.get("summary") or adv.get("details") or "").strip()
            summary = summary.replace("\n", " ")[:120]
            pkgs = set()
            for aff in adv.get("affected", []):
                pkg = aff.get("package", {})
                if pkg.get("ecosystem") == "npm" and pkg.get("name"):
                    pkgs.add(pkg["name"])
            for p in (pkgs or {"?"}):
                rows.append((adv_id, p, summary))
    return rows


def download(url: str) -> bytes:
    print(f"Downloading OSV npm feed... ({url})")
    with urllib.request.urlopen(url, timeout=120) as resp:
        return resp.read()


def main():
    ap = argparse.ArgumentParser(description="Fetch real malicious-npm metadata from OSV")
    ap.add_argument("--limit", type=int, default=0, help="Cap the number of rows saved")
    args = ap.parse_args()

    try:
        data = download(OSV_NPM_ZIP)
    except Exception as e:  # noqa: BLE001
        print(f"Download failed: {e}")
        print("Check your internet connection and try again.")
        sys.exit(1)

    rows = parse_osv_zip(data)
    if args.limit:
        rows = rows[:args.limit]

    with open(OUT_CSV, "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["advisory_id", "package", "summary"])
        w.writerows(rows)

    pkgs = sorted({p for _, p, _ in rows})
    print(f"\nMalicious npm advisories found : {len(rows)}")
    print(f"Distinct packages             : {len(pkgs)}")
    print(f"Saved to                      : {OUT_CSV}")
    print("\nExamples:")
    for adv_id, p, s in rows[:8]:
        print(f"  {adv_id}  {p}  - {s[:60]}")


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""
Unit tests for the npm malicious install script scanner.

Run from the repo root:
  python -m unittest discover -s tests
"""

import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scanner"))

from npm_scanner import (  # noqa: E402
    scan_package, shannon_entropy, looks_encoded, to_sarif,
)

DEMO = ROOT / "demo"


def make_pkg(tmp, pkg_json, files):
    import json
    d = Path(tmp)
    (d / "package.json").write_text(json.dumps(pkg_json))
    for name, content in files.items():
        (d / name).write_text(content)
    return d


class TestVerdicts(unittest.TestCase):
    def test_clean_sample_is_clean(self):
        self.assertEqual(scan_package(DEMO / "clean-sample")["verdict"], "clean")

    def test_malicious_sample_is_malicious(self):
        rep = scan_package(DEMO / "malicious-sample")
        self.assertEqual(rep["verdict"], "MALICIOUS")
        self.assertGreaterEqual(rep["risk_score"], 50)

    def test_obfuscated_sample_is_caught(self):
        rep = scan_package(DEMO / "obfuscated-sample")
        self.assertEqual(rep["verdict"], "MALICIOUS")
        rules = {f["rule"] for f in rep["findings"]}
        self.assertIn("obfuscation", rules)


class TestEntropy(unittest.TestCase):
    def test_entropy_values(self):
        self.assertLess(shannon_entropy("aaaaaaaa"), 1.0)
        self.assertGreater(shannon_entropy("A1b2C3d4E5f6G7h8"), 3.0)

    def test_looks_encoded(self):
        self.assertTrue(looks_encoded("ZXZhbChyZXF1aXJlKCdjaGlsZF9wcm9jZXNz"))
        self.assertFalse(looks_encoded("this is a normal english sentence"))

    def test_base64_blob_flagged(self):
        with tempfile.TemporaryDirectory() as tmp:
            pkg = make_pkg(
                tmp,
                {"name": "enc", "version": "1.0.0",
                 "scripts": {"postinstall": "node x.js"}},
                {"x.js": "const b='ZXZhbChyZXF1aXJlKCdjaGlsZF9wcm9jZXNzJykpKQ==';"},
            )
            rep = scan_package(pkg)
            rules = {f["rule"] for f in rep["findings"]}
            self.assertIn("high_entropy_string", rules)

    def test_english_not_flagged_as_entropy(self):
        with tempfile.TemporaryDirectory() as tmp:
            pkg = make_pkg(
                tmp,
                {"name": "eng", "version": "1.0.0"},
                {"index.js": "const msg='the quick brown fox jumps over the lazy dog';"},
            )
            rules = {f["rule"] for f in scan_package(pkg)["findings"]}
            self.assertNotIn("high_entropy_string", rules)


class TestCombo(unittest.TestCase):
    def test_exfil_combo_catches_runtime_theft(self):
        with tempfile.TemporaryDirectory() as tmp:
            pkg = make_pkg(
                tmp,
                {"name": "rt", "version": "1.0.0"},  # no install hook
                {"index.js": "const https=require('https');"
                             "const k=process.env.AWS_SECRET;module.exports=k;"},
            )
            full = scan_package(pkg)
            self.assertEqual(full["verdict"], "MALICIOUS")
            self.assertIn("exfil_combo", {f["rule"] for f in full["findings"]})
            # Without combos it would be below threshold
            no_combo = scan_package(pkg, use_combos=False)
            self.assertEqual(no_combo["verdict"], "clean")


class TestSarif(unittest.TestCase):
    def test_sarif_shape(self):
        reports = [scan_package(DEMO / "malicious-sample")]
        sarif = to_sarif(reports)
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertIn("runs", sarif)
        self.assertGreater(len(sarif["runs"][0]["results"]), 0)


if __name__ == "__main__":
    unittest.main()

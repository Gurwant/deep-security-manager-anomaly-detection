import csv
import json
import unittest
from datetime import datetime, timezone
from pathlib import Path
from tempfile import TemporaryDirectory

from main import report
from reporting import save


class Reports(unittest.TestCase):
    def test_files(self):
        data = {"computers": [{"ID": 1, "hostName": "=1+2<script>", "policyID": 0},
                              {"ID": 2}], "settings": {}}
        output = report(data, datetime.now(timezone.utc))
        self.assertEqual(output["unknown_only"], 1)
        self.assertEqual(output["non_compliant"], 1)
        self.assertEqual(output["failures_by_check"]["policy_drift"], 1)
        with TemporaryDirectory() as tmp:
            base = save(output, Path(tmp))
            self.assertEqual(json.loads(base.with_suffix(".json").read_bytes()), output)
            html = base.with_suffix(".html").read_text(encoding="utf-8")
            self.assertIn("&lt;script&gt;", html)
            self.assertNotIn("<script>", html)
            with base.with_suffix(".csv").open(encoding="utf-8-sig", newline="") as stream:
                rows = list(csv.DictReader(stream))
            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0]["host"], "'=1+2<script>")
            with self.assertRaises(FileExistsError):
                save(output, Path(tmp))

    def test_no_findings(self):
        output = report({"computers": [{"ID": 1}], "settings": {}}, datetime.now(timezone.utc))
        with TemporaryDirectory() as tmp:
            base = save(output, Path(tmp))
            self.assertIn("No computers match", base.with_suffix(".html").read_text(encoding="utf-8"))
            self.assertEqual(len(base.with_suffix(".csv").read_bytes().splitlines()), 1)

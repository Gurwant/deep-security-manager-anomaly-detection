import io
import os
import unittest
from datetime import datetime, timezone, timedelta
from unittest.mock import patch

from types import SimpleNamespace
from main import api_key, collect, scan, protection, policy


class Tests(unittest.TestCase):
    def test_week(self):
        now = datetime(2026, 1, 1, tzinfo=timezone.utc)
        for seconds, status in [(604800, "PASS"), (604801, "FAIL"), (-1, "UNKNOWN")]:
            stamp = {"lastScheduledScan": int(now.timestamp() - seconds) * 1000, "lastManualScan": 1}
            self.assertTrue(scan.check(stamp, now).startswith(status))

    def test_missing(self):
        for value in [None, "", "invalid", "2020-01-01"]:
            self.assertTrue(scan.check({"lastManualScan": value}, datetime.now(timezone.utc)).startswith("UNKNOWN"))

    def test_setting(self):
        self.assertEqual(protection.check({"value": "true"}), "PASS")
        self.assertTrue(protection.check(False).startswith("FAIL"))
        self.assertTrue(protection.check({}).startswith("UNKNOWN"))

    def test_baseline(self):
        enabled = {"example": {"value": "true"}}
        disabled = {"example": {"value": "false"}}
        self.assertEqual(policy.check("1", enabled, enabled), "PASS")
        self.assertEqual(policy.check("1", disabled, enabled), "FAIL: example")
        self.assertTrue(policy.check("1", None, enabled).startswith("UNKNOWN"))
        self.assertTrue(policy.check("0", enabled, None).startswith("FAIL"))
        self.assertTrue(policy.check("1", {"other": {"value": "x"}}, enabled).startswith("UNKNOWN"))

    @patch("sys.platform", "win32")
    def test_windows(self):
        def read(name, kind, flags):
            self.assertEqual((name, kind, flags), ("DSM-Audit:host:4119", 1, 0))
            return {"CredentialBlob": "example".encode("utf-16-le")}
        fake = SimpleNamespace(CRED_TYPE_GENERIC=1, CredRead=read)
        with patch.dict("sys.modules", win32cred=fake):
            self.assertEqual(api_key("HOST:4119"), "example")

    @patch("sys.platform", "win32")
    @patch.dict(os.environ, DSM_API_KEY="unused")
    def test_no_fallback(self):
        with patch.dict("sys.modules", win32cred=SimpleNamespace()):
            with self.assertRaises(ValueError):
                api_key("host")

    @patch("sys.platform", "linux")
    @patch.dict(os.environ, DSM_API_KEY="test")
    @patch("main.build_opener")
    def test_shared_policy(self, opener):
        request = opener.return_value.open
        request.side_effect = [
            io.BytesIO(b'{"computers":[{"ID":3,"policyID":8,"computerStatus":{"agentStatusMessages":["Unmanaged"]}},{"ID":1,"policyID":7},{"ID":2,"policyID":7}]}'),
            io.BytesIO(b'{"policySettings":{"example":{"value":"false"}}}')]
        self.assertEqual(collect("https://example.org")["settings"]["7"]["example"]["value"], "false")
        self.assertEqual(request.call_count, 2)
        self.assertEqual(request.call_args_list[0].args[0].full_url, "https://example.org/api/computers?expand=computerStatus&expand=antiMalware&expand=computerSettings&overrides=false")
        self.assertIn("overrides=false", request.call_args.args[0].full_url)

    def test_tls_modes_are_isolated(self):
        import ssl
        from main import tls_context
        with patch("sys.stderr", new_callable=io.StringIO) as warning:
            unchecked = tls_context(True)
            self.assertIn("WARNING", warning.getvalue())
        self.assertFalse(unchecked.check_hostname)
        self.assertEqual(unchecked.verify_mode, ssl.CERT_NONE)
        normal = tls_context()
        self.assertTrue(normal.check_hostname)
        self.assertEqual(normal.verify_mode, ssl.CERT_REQUIRED)

    @patch("main.api_key", return_value="secret-example")
    @patch("main.build_opener")
    def test_inventory_400(self, opener, key):
        from urllib.error import HTTPError
        request = opener.return_value.open
        body = io.BytesIO(b'{"message":"invalid parameter secret-example"}')
        request.side_effect = HTTPError("https://example.org", 400, "Bad Request", {}, body)
        with self.assertRaisesRegex(ValueError, "returned HTTP 400") as err:
            collect("https://example.org")
        self.assertIn("invalid parameter", str(err.exception))
        self.assertNotIn("secret-example", str(err.exception))
        request.assert_called_once()
        self.assertEqual(request.call_args.args[0].full_url, "https://example.org/api/computers?expand=computerStatus&expand=antiMalware&expand=computerSettings&overrides=false")

    def test_report_scope(self):
        from main import SETTING, report
        now = datetime.now(timezone.utc)
        policy = {SETTING: {"value": "true"}}
        good = {"ID": 1, "policyID": 7, "computerSettings": policy,
                "antiMalware": {"lastManualScan": int(now.timestamp()*1000)}}
        skip = {"ID": 2, "computerStatus": {"agentStatus": "inactive",
                "agentStatusMessages": [" Unmanaged "]}}
        data = {"settings": {"7": policy}, "computers": [
            good, skip, {"ID": 3}, {"ID": 4, "policyID": 0,
                                    "computerStatus": {"agentStatus": "inactive"}}]}
        result = report(data, now)
        self.assertEqual(result["agents"], 3)
        self.assertEqual(result["excluded_unmanaged"], 1)
        self.assertEqual(result["failed_checks"], 1)
        self.assertEqual(result["unknown_checks"], 5)
        self.assertEqual([r["id"] for r in result["results"]], ["4"])
        self.assertEqual(len(report(data, now, True)["results"]), 3)
        data["computers"] = [skip]
        self.assertEqual(report(data, now)["agents"], 0)

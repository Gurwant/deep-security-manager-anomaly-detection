import io
import os
import unittest
from datetime import datetime, timezone, timedelta
from unittest.mock import patch

from types import SimpleNamespace
from main import api_key, collect, scan, protection, policy


class Tests(unittest.TestCase):
    def test_week(self):
        now = datetime.now(timezone.utc)
        for seconds, status in [(604800, "PASS"), (604801, "FAIL"), (-1, "UNKNOWN")]:
            stamp = (now - timedelta(seconds=seconds)).isoformat()
            self.assertTrue(scan.check(stamp, now).startswith(status))

    def test_missing(self):
        for value in [None, "", "invalid", "2020-01-01"]:
            self.assertTrue(scan.check(value, datetime.now(timezone.utc)).startswith("UNKNOWN"))

    def test_setting(self):
        self.assertEqual(protection.check({"value": "true"}), "PASS")
        self.assertTrue(protection.check(False).startswith("FAIL"))
        self.assertTrue(protection.check({}).startswith("UNKNOWN"))

    def test_baseline(self):
        self.assertEqual(policy.check("1", "1"), "PASS")
        self.assertTrue(policy.check("2", "1").startswith("FAIL"))
        self.assertTrue(policy.check("1", None).startswith("UNKNOWN"))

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
            io.BytesIO(b'{"computers":[{"ID":1,"policyID":7},{"ID":2,"policyID":7}]}'),
            io.BytesIO(b'{"value":"false"}')]
        self.assertEqual(collect("https://example.org")["settings"]["7"]["value"], "false")
        self.assertEqual(request.call_count, 2)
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
        def bad_request():
            body = io.BytesIO(b'{"message":"invalid parameter secret-example"}')
            return HTTPError("https://example.org", 400, "Bad Request", {}, body)
        request.side_effect = [bad_request(), io.BytesIO(b'{"computers":[]}')]
        with patch("sys.stderr", new_callable=io.StringIO) as warning:
            collect("https://example.org")
        self.assertNotIn("secret-example", warning.getvalue())
        self.assertIn("invalid parameter", warning.getvalue())
        self.assertEqual(request.call_args.args[0].full_url, "https://example.org/api/computers")
        request.side_effect = [bad_request(), bad_request()]
        with patch("sys.stderr", new_callable=io.StringIO):
            with self.assertRaisesRegex(ValueError, "GET /api/computers returned HTTP 400") as err:
                collect("https://example.org")
        self.assertNotIn("secret-example", str(err.exception))

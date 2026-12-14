#!/usr/bin/env python3
"""Tests of AbuseIPDB/custom-abuseipdb.py, run offline with a stub for `requests` and a stub Wazuh socket.

    python3 -I -B -m unittest discover -s tests -p test_abuseipdb.py -v
"""
import ast
import importlib.util
import json
import sys
import tempfile
import types
import unittest
from pathlib import Path
from unittest import mock

SCRIPT = Path(__file__).resolve().parent.parent / "AbuseIPDB" / "custom-abuseipdb.py"


def load():
    """Import the integration script under a throwaway name, with `requests` stubbed if it is not installed."""
    stub = types.ModuleType("requests")
    stub.get = None
    auth = types.ModuleType("requests.auth")
    auth.HTTPBasicAuth = object
    stub.auth = auth
    with mock.patch.dict(sys.modules, {"requests": stub, "requests.auth": auth}):
        spec = importlib.util.spec_from_file_location("custom_abuseipdb", SCRIPT)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
    return mod


class Response:
    status_code = 200

    def __init__(self, data):
        self._data = data

    def json(self):
        return {"data": self._data}


class AbuseIPDBTest(unittest.TestCase):
    def test_script_parses(self):
        ast.parse(SCRIPT.read_text(), str(SCRIPT))

    def test_alert_is_enriched(self):
        mod = load()
        data = {"abuseConfidenceScore": 90, "countryCode": "NL", "usageType": "Hosting", "isp": "X",
                "domain": "x.example", "totalReports": 4, "lastReportedAt": "2026-12-01T00:00:00+00:00"}
        alert = {"id": "1", "rule": {"id": "5710", "description": "d"}, "full_log": "l", "data": {"srcip": "1.2.3.4"}}
        with mock.patch.object(mod.requests, "get", return_value=Response(data)) as get:
            out = mod.request_abuseipdb_info(alert, "KEY")
        self.assertEqual(get.call_args.kwargs["headers"]["Key"], "KEY")
        self.assertEqual(out["abuseipdb"]["found"], 1)
        self.assertEqual(out["abuseipdb"]["abuse_confidence_score"], 90)
        self.assertEqual(out["abuseipdb"]["source"]["srcip"], "1.2.3.4")

    def test_alert_without_srcip_is_skipped(self):
        mod = load()
        self.assertFalse(mod.request_abuseipdb_info({"data": {}}, "KEY"))

    def test_debug_never_logs_the_api_key(self):
        mod = load()
        with tempfile.TemporaryDirectory() as tmp:
            alert_file = Path(tmp) / "alert.json"
            alert_file.write_text(json.dumps({"id": "1", "data": {}, "agent": {"id": "000"}}))
            log = Path(tmp) / "integrations.log"
            mod.log_file = str(log)
            mod.debug_enabled = True
            with mock.patch("builtins.print"):
                mod.main(["custom-abuseipdb", str(alert_file), "SECRET-KEY", "debug"])
            self.assertNotIn("SECRET-KEY", log.read_text())


if __name__ == "__main__":
    unittest.main()

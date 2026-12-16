#!/usr/bin/env python3
"""Tests of AbuseIPDB/custom-abuseipdb.py, run the way wazuh-integratord runs it: with the arguments Wazuh 4.14 passes
(the alert file, the API key, the hook URL, "debug" or nothing, the options file, the timeout and the retries), from an
integrations folder beside logs/ and queue/sockets/, as in /var/ossec. A stand-in for requests answers as AbuseIPDB's
v2 check API does, so nothing leaves the machine, and a socket in place of analysisd's queue keeps what the script
sends. tests/cases.py's abuseipdb phase sends such events to a real manager, for rule 100651.

    python3 -I -B -m unittest discover -s tests -p test_abuseipdb.py -v
"""
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
SCRIPT = REPO / "AbuseIPDB" / "custom-abuseipdb.py"
URL = "https://api.abuseipdb.com/api/v2/check"
KEY = "not-a-real-key-5f0c1d2e3a4b"
ALERT_ID = "1765792800.40213"
FULL_LOG = "Dec 15 10:00:00 web01 sshd[4242]: Failed password for root from 203.0.113.10 port 52144 ssh2"

# Imported by the script in place of requests (the script's folder comes first on sys.path): records each call in
# $FAKE_ABUSEIPDB_CALLS and answers with $FAKE_ABUSEIPDB_ANSWER.
FAKE_REQUESTS = '''import json
import os


class _Response(object):
    def __init__(self, status, body):
        self.status_code = status
        self._body = body

    def json(self):
        return json.loads(json.dumps(self._body))


def get(url, params=None, headers=None, timeout=None, **other):
    with open(os.environ["FAKE_ABUSEIPDB_CALLS"], "a") as fh:
        fh.write(json.dumps({"url": url, "params": params, "headers": headers, "timeout": timeout,
                             "other": sorted(other)}) + "\\n")
    answer = json.loads(os.environ["FAKE_ABUSEIPDB_ANSWER"])
    return _Response(answer["status"], answer["body"])
'''


def check_answer(score, reports, last=None):
    """AbuseIPDB's answer to GET /api/v2/check for 203.0.113.10."""
    return {"status": 200, "body": {"data": {
        "ipAddress": "203.0.113.10", "isPublic": True, "ipVersion": 4, "isWhitelisted": False,
        "abuseConfidenceScore": score, "countryCode": "NL", "usageType": "Data Center/Web Hosting/Transit",
        "isp": "Example Hosting B.V.", "domain": "example.net", "hostnames": [], "isTor": False,
        "totalReports": reports, "numDistinctUsers": reports, "lastReportedAt": last}}}


REPORTED = check_answer(100, 52, "2026-12-15T09:58:12+00:00")
NOT_REPORTED = check_answer(0, 0)
REFUSED = {"status": 401, "body": {"errors": [{
    "detail": "Authentication failed. Your API key is either missing, incorrect, or revoked. Note: The APIv2 key "
              "differs from the APIv1 key.", "status": 401}]}}


def alert(agent=None, **over):
    """An sshd authentication failure alert, as integratord writes it to the file it passes."""
    a = {"timestamp": "2026-12-15T10:00:00.000+0000", "id": ALERT_ID,
         "rule": {"level": 5, "description": "sshd: authentication failed.", "id": "5760",
                  "groups": ["syslog", "sshd", "authentication_failed"]},
         "agent": agent or {"id": "001", "name": "web01", "ip": "10.0.5.21"},
         "manager": {"name": "wazuh-manager"}, "full_log": FULL_LOG, "location": "/var/log/auth.log",
         "decoder": {"parent": "sshd", "name": "sshd"},
         "data": {"srcip": "203.0.113.10", "srcport": "52144", "dstuser": "root"}}
    a.update(over)
    return {k: v for k, v in a.items() if v is not None}


def source(**over):
    s = {"alert_id": ALERT_ID, "rule": "5760", "description": "sshd: authentication failed.", "full_log": FULL_LOG,
         "srcip": "203.0.113.10"}
    s.update(over)
    return {k: v for k, v in s.items() if v is not None}


def analysisd_split(datagram):
    """The queue, location and message of DATAGRAM, as analysisd's OS_CleanMSG splits them: the location ends at the
    first ":" that "|" doesn't escape, and "|" escapes the character after it (wstr_chr_escape, wstr_unescape)."""
    assert datagram[1] == ":", datagram
    rest, location, escaped = datagram[2:], [], False
    for i, c in enumerate(rest):
        if escaped:
            location.append(c)
            escaped = False
        elif c == ":":
            return datagram[0], "".join(location), rest[i + 1:]
        elif c == "|":
            escaped = True
        else:
            location.append(c)
    raise AssertionError("no location in %r" % datagram)


class Run(object):
    def __init__(self, proc, sent, calls, log):
        self.proc, self.sent, self.calls, self.log = proc, sent, calls, log

    def event(self):
        """The one event the script sent: (location, decoded JSON)."""
        assert len(self.sent) == 1, self.sent
        queue, location, message = analysisd_split(self.sent[0])
        assert queue == "1", self.sent[0]
        return location, json.loads(message)


class CustomAbuseIPDB(unittest.TestCase):
    def setUp(self):
        root = Path(tempfile.mkdtemp(prefix="abuseipdb-")).resolve()
        if len(str(root / "queue" / "sockets" / "queue")) > 100:  # a socket's path holds 104 bytes on macOS
            shutil.rmtree(root)
            root = Path(tempfile.mkdtemp(prefix="abuseipdb-", dir="/tmp")).resolve()
        self.addCleanup(shutil.rmtree, root, True)
        self.root = root
        (root / "integrations" / "requests").mkdir(parents=True)
        (root / "logs").mkdir()
        (root / "queue" / "sockets").mkdir(parents=True)
        shutil.copy(SCRIPT, root / "integrations" / "custom-abuseipdb.py")
        (root / "integrations" / "requests" / "__init__.py").write_text(FAKE_REQUESTS)
        (root / "integrations" / "requests" / "auth.py").write_text("class HTTPBasicAuth(object):\n    pass\n")
        self.queue = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
        self.addCleanup(self.queue.close)
        self.queue.bind(str(root / "queue" / "sockets" / "queue"))
        self.queue.setblocking(False)

    def run_script(self, the_alert, answer=REPORTED, debug=False, argv=None):
        alert_file = self.root / "alert.json"
        alert_file.write_text(json.dumps(the_alert))
        if argv is None:
            # wazuh-integratord 4.14 (os_integrator/integrator.c) breaks its command line on spaces into at most 9
            # parts: the alert file, the API key, the hook URL, "debug" or "", the options file or "", the timeout,
            # the retries and, without debug, "> /dev/null 2>&1".
            argv = [str(alert_file), KEY, "", "debug" if debug else "", "", "10", "3"]
            if not debug:
                argv.append("> /dev/null 2>&1")
        calls_file = self.root / "calls.jsonl"
        env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "FAKE_ABUSEIPDB_CALLS": str(calls_file),
               "FAKE_ABUSEIPDB_ANSWER": json.dumps(answer)}
        proc = subprocess.run([sys.executable, "-E", "-s", str(self.root / "integrations" / "custom-abuseipdb.py")]
                              + argv, capture_output=True, text=True, env=env, timeout=60)
        sent = []
        while True:
            try:
                sent.append(self.queue.recv(65536).decode("utf-8"))
            except BlockingIOError:
                break
        calls = [json.loads(line) for line in calls_file.read_text().splitlines()] if calls_file.exists() else []
        log_file = self.root / "logs" / "integrations.log"
        return Run(proc, sent, calls, log_file.read_text() if log_file.exists() else "")

    def assertRan(self, run):
        self.assertEqual(run.proc.returncode, 0, run.proc.stderr)

    def test_the_script_parses(self):
        compile(SCRIPT.read_text(encoding="utf-8"), str(SCRIPT), "exec")

    def test_an_address_abuseipdb_reports_is_sent_from_the_agent(self):
        run = self.run_script(alert())
        self.assertRan(run)
        self.assertEqual(run.event(), ("[001] (web01) 10.0.5.21->abuseipdb", {
            "abuseipdb": {"found": 1, "source": source(), "abuse_confidence_score": 100, "country_code": "NL",
                          "usage_type": "Data Center/Web Hosting/Transit", "isp": "Example Hosting B.V.",
                          "domain": "example.net", "total_reports": 52,
                          "last_reported_at": "2026-12-15T09:58:12+00:00"},
            "integration": "custom-abuseipdb"}))
        self.assertEqual(len(run.calls), 1)
        call = run.calls[0]
        self.assertEqual((call["url"], call["params"], call["other"]),
                         (URL, {"maxAgeInDays": "90", "ipAddress": "203.0.113.10"}, []))
        self.assertEqual(call["headers"],
                         {"Accept-Encoding": "gzip, deflate", "Accept": "application/json", "Key": KEY})
        # integratord waits for the script, and the other integrations wait with it
        self.assertIsNotNone(call["timeout"])
        self.assertLessEqual(call["timeout"], 30)

    def test_an_ipv6_agent_address_is_escaped_in_the_location(self):
        run = self.run_script(alert(agent={"id": "002", "name": "web02", "ip": "2001:db8::5"}))
        self.assertRan(run)
        self.assertTrue(run.sent[0].startswith("1:[002] (web02) 2001|:db8|:|:5->abuseipdb:{"), run.sent[0])
        location, event = run.event()
        self.assertEqual(location, "[002] (web02) 2001:db8::5->abuseipdb")
        self.assertEqual(event["abuseipdb"]["abuse_confidence_score"], 100)

    def test_an_agent_without_an_address(self):
        run = self.run_script(alert(agent={"id": "003", "name": "web03"}))
        self.assertRan(run)
        self.assertEqual(run.event()[0], "[003] (web03) any->abuseipdb")

    def test_the_managers_own_alert_is_sent_without_an_agent(self):
        run = self.run_script(alert(agent={"id": "000", "name": "wazuh-manager"}))
        self.assertRan(run)
        self.assertTrue(run.sent[0].startswith("1:abuseipdb:{"), run.sent[0])
        self.assertEqual(run.event()[0], "abuseipdb")

    def test_an_address_nobody_reported_is_sent_without_a_score(self):
        run = self.run_script(alert(), answer=NOT_REPORTED)
        self.assertRan(run)
        self.assertEqual(run.event()[1], {"abuseipdb": {"found": 0, "source": source()},
                                          "integration": "custom-abuseipdb"})

    def test_an_alert_without_a_source_address_asks_nothing(self):
        for the_alert in (alert(data={"dstuser": "root"}), alert(data=None)):
            run = self.run_script(the_alert)
            self.assertRan(run)
            self.assertEqual((run.calls, run.sent), ([], []))

    def test_an_alert_without_full_log(self):
        run = self.run_script(alert(full_log=None))
        self.assertRan(run)
        self.assertEqual(run.event()[1]["abuseipdb"]["source"], source(full_log=None))

    def test_a_refused_call_is_sent_as_an_error(self):
        run = self.run_script(alert(), answer=REFUSED)
        self.assertRan(run)
        self.assertEqual(run.event(), ("abuseipdb", {
            "abuseipdb": {"error": 401, "description": REFUSED["body"]["errors"][0]["detail"]},
            "integration": "custom-abuseipdb"}))

    def test_the_api_key_is_never_logged(self):
        for debug in (False, True):
            run = self.run_script(alert(), debug=debug)
            self.assertRan(run)
            self.assertIn(str(self.root / "alert.json"), run.log)
            self.assertEqual("# Processing alert" in run.log, debug)
            for where, text in (("integrations.log", run.log), ("stdout", run.proc.stdout),
                                ("stderr", run.proc.stderr)):
                self.assertNotIn(KEY, text, "the key is in %s (debug %s)" % (where, debug))

    def test_wrong_arguments(self):
        run = self.run_script(alert(), argv=[str(self.root / "alert.json")])
        self.assertEqual(run.proc.returncode, 1)
        self.assertIn("Wrong arguments", run.log)
        self.assertEqual((run.calls, run.sent), ([], []))


if __name__ == "__main__":
    unittest.main()

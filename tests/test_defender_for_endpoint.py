#!/usr/bin/env python3
"""Tests of Office Defender/defender_for_endpoint_alerts.py and defender_for_endpoint_non_alert.py: each script runs as
cron runs it, with a stand-in for urllib.request.urlopen that answers as Entra ID's token endpoint and the Defender for
Endpoint API do (nothing leaves the machine; a host the test doesn't know fails as an unknown host does), and a socket
in place of analysisd's queue keeps what the script sends. The events must be the ones the rules in
109000-microsoft_defender.xml read, which tests/cases.py's office_defender phase sends to a real manager.

    python3 -I -B -m unittest discover -s tests -p test_defender_for_endpoint.py -v
"""
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import unittest
import urllib.parse
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
FOLDER = REPO / "Office Defender"
ALERTS = FOLDER / "defender_for_endpoint_alerts.py"
NON_ALERT = FOLDER / "defender_for_endpoint_non_alert.py"
RULES = FOLDER / "109000-microsoft_defender.xml"
API = "https://api.securitycenter.microsoft.com/api/"
TOKEN = "not-a-real-token-7d3e"

# Runs the script given as argv[1] with urllib.request.urlopen answering from $FAKE_ANSWERS ([[URL prefix, JSON body],
# ...]; anything else raises URLError) and recording each request in $FAKE_CALLS, and with analysisd's queue socket
# at $FAKE_QUEUE.
RUNNER = '''import json
import os
import runpy
import socket
import sys
import urllib.error
import urllib.request

QUEUE = "/var/ossec/queue/sockets/queue"


class Socket(socket.socket):
    def connect(self, address):
        return super().connect(os.environ["FAKE_QUEUE"] if address == QUEUE else address)


class Response(object):
    def __init__(self, body):
        self.body = json.dumps(body).encode("utf-8")

    def read(self):
        return self.body


def urlopen(req, *args, **kwargs):
    url = req.full_url if isinstance(req, urllib.request.Request) else req
    data = req.data if isinstance(req, urllib.request.Request) else None
    with open(os.environ["FAKE_CALLS"], "a") as fh:
        fh.write(json.dumps({"url": url, "data": data.decode("utf-8") if data else None,
                             "headers": dict(req.header_items()) if isinstance(req, urllib.request.Request) else {},
                             "args": len(args), "kwargs": sorted(kwargs)}) + "\\n")
    for prefix, body in json.loads(os.environ["FAKE_ANSWERS"]):
        if url.startswith(prefix):
            return Response(body)
    raise urllib.error.URLError("unknown host or path: %s" % url)


socket.socket = Socket
urllib.request.urlopen = urlopen
script = sys.argv[1]
sys.argv = [script]
runpy.run_path(script, run_name="__main__")
'''

TENANT = "00000000-0000-0000-0000-000000000000"
MACHINE_ID = "4f2c8e1a9b7d6c5e3f1a0b9c8d7e6f5a4b3c2d1e"


def alert(severity, title, n):
    """An alert as GET /api/alerts lists it."""
    return {"id": "da638700000000000000_%d" % n, "incidentId": 4100 + n, "investigationId": None, "assignedTo": None,
            "severity": severity, "status": "New", "classification": None, "determination": None,
            "investigationState": "Queued", "detectionSource": "WindowsDefenderAv", "category": "Malware",
            "threatFamilyName": "EICAR", "title": title, "description": "A test file was detected.",
            "alertCreationTime": "2026-12-16T09:00:00.1234567Z", "firstEventTime": "2026-12-16T08:59:58.0000000Z",
            "lastEventTime": "2026-12-16T08:59:59.0000000Z", "lastUpdateTime": "2026-12-16T09:00:01.0000000Z",
            "resolvedTime": None, "machineId": MACHINE_ID, "computerDnsName": "ws01.contoso.local",
            "rbacGroupName": "Workstations", "aadTenantId": TENANT, "threatName": "Virus:DOS/EICAR_Test_File",
            "mitreTechniques": [], "relatedUser": {"userName": "alice", "domainName": "CONTOSO"}, "comments": [],
            "evidence": []}


HIGH = alert("High", "'EICAR_Test_File' malware was detected", 1)
LOW = alert("Low", "'EICAR_Test_File' malware was prevented", 2)
INDICATOR = {"id": "995", "indicatorValue": "203.0.113.66", "indicatorType": "IpAddress", "action": "Block",
             "severity": "High", "title": "Known command and control address", "description": "Blocked by policy.",
             "createdBy": "secadmin@contoso.com", "creationTimeDateTimeUtc": "2026-12-15T10:00:00Z",
             "expirationTime": None, "generateAlert": True, "rbacGroupNames": [], "mitreTechniques": []}
MACHINE = {"id": MACHINE_ID, "computerDnsName": "ws01.contoso.local", "firstSeen": "2026-01-05T08:00:00Z",
           "lastSeen": "2026-12-16T09:00:00Z", "osPlatform": "Windows11", "osProcessor": "x64", "version": "23H2",
           "lastIpAddress": "10.0.5.31", "healthStatus": "Active", "rbacGroupName": "Workstations",
           "riskScore": "Low", "exposureLevel": "Medium", "onboardingStatus": "Onboarded", "machineTags": []}
DOMAIN_ALERT = alert("Medium", "Connection to a custom network indicator", 3)
RECOMMENDATION = {"id": "va-_-microsoft-_-edge", "productName": "edge", "recommendationName": "Update Microsoft Edge",
                  "weaknesses": 3, "vendor": "microsoft", "recommendationCategory": "Application",
                  "publicExploit": False, "activeAlert": False, "remediationType": "Update", "status": "Active",
                  "exposureImpact": 1.2, "totalMachineCount": 12, "exposedMachinesCount": 4}
SCORE = {"time": "2026-12-16T09:00:00Z", "score": 33.4, "rbacGroupName": "Workstations", "rbacGroupId": 10}
SOFTWARE = {"id": "microsoft-_-edge", "name": "edge", "vendor": "microsoft", "weaknesses": 3,
            "publicExploit": False, "activeAlert": False, "exposedMachines": 4, "impactScore": 1.2}
VULNERABILITY = {"id": MACHINE_ID + "_edge_131.0.2903.112__CVE-2026-0042", "cveId": "CVE-2026-0042",
                 "machineId": MACHINE_ID, "fixingKbId": None, "productName": "edge", "productVendor": "microsoft",
                 "productVersion": "131.0.2903.112", "severity": "High"}

ANSWERS = [
    ["https://login.microsoftonline.com/", {"token_type": "Bearer", "expires_in": "3599", "access_token": TOKEN}],
    [API + "alerts?", {"value": [HIGH, LOW]}],
    [API + "indicators", {"value": [INDICATOR]}],
    [API + "machines", {"value": [MACHINE]}],
    [API + "domains/", {"value": [DOMAIN_ALERT]}],
    [API + "recommendations", {"value": [RECOMMENDATION]}],
    [API + "exposureScore/ByMachineGroups", {"value": [SCORE]}],
    [API + "Software", {"value": [SOFTWARE]}],
    [API + "vulnerabilities/machinesVulnerabilities", {"value": [VULNERABILITY]}],
]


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


def rules():
    """What the rules read: 109000's location, and the query each of its children wants (rule id -> regex)."""
    text = RULES.read_text()
    location = re.search(r'<rule id="109000".*?<location>([^<]+)</location>', text, re.S).group(1)
    queries = {}
    for rid, body in re.findall(r'<rule id="(\d+)" level="\d+">(.*?)</rule>', text, re.S):
        m = re.search(r'<field name="query">([^<]+)</field>', body)
        if m:
            queries[rid] = m.group(1)
    return location, queries


class Run(object):
    def __init__(self, proc, sent, calls):
        self.proc, self.sent, self.calls = proc, sent, calls

    def events(self):
        """Every event the script sent: (location, decoded JSON)."""
        out = []
        for datagram in self.sent:
            queue, location, message = analysisd_split(datagram)
            assert queue == "1", datagram
            out.append((location, json.loads(message)))
        return out


class DefenderForEndpointScripts(unittest.TestCase):
    def setUp(self):
        root = Path(tempfile.mkdtemp(prefix="defender-")).resolve()
        if len(str(root / "queue")) > 100:  # a socket's path holds 104 bytes on macOS
            shutil.rmtree(root)
            root = Path(tempfile.mkdtemp(prefix="defender-", dir="/tmp")).resolve()
        self.addCleanup(shutil.rmtree, root, True)
        self.root = root
        (root / "runner.py").write_text(RUNNER)
        self.queue = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
        self.addCleanup(self.queue.close)
        self.queue.bind(str(root / "queue"))
        self.queue.setblocking(False)

    def run_script(self, script):
        calls_file = self.root / "calls.jsonl"
        if calls_file.exists():
            calls_file.unlink()
        shutil.copy(script, self.root / script.name)
        env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "FAKE_CALLS": str(calls_file),
               "FAKE_ANSWERS": json.dumps(ANSWERS), "FAKE_QUEUE": str(self.root / "queue")}
        proc = subprocess.run([sys.executable, "-I", str(self.root / "runner.py"), str(self.root / script.name)],
                              capture_output=True, text=True, env=env, timeout=60)
        sent = []
        while True:
            try:
                sent.append(self.queue.recv(65536).decode("utf-8"))
            except BlockingIOError:
                break
        calls = [json.loads(line) for line in calls_file.read_text().splitlines()] if calls_file.exists() else []
        return Run(proc, sent, calls)

    def assertRan(self, run):
        self.assertEqual(run.proc.returncode, 0, run.proc.stderr[-2000:])

    def assertAskedForAToken(self, run):
        token = run.calls[0]
        self.assertEqual(token["url"], "https://login.microsoftonline.com//oauth2/token")
        self.assertEqual(urllib.parse.parse_qs(token["data"])["resource"], ["https://api.securitycenter.microsoft.com"])
        for call in run.calls[1:]:
            self.assertTrue(call["url"].startswith(API), call["url"])
            self.assertIsNone(call["data"])
            self.assertEqual(call["headers"].get("Authorization"), "Bearer " + TOKEN)

    def test_the_scripts_parse(self):
        for script in (ALERTS, NON_ALERT):
            compile(script.read_text(encoding="utf-8"), str(script), "exec")

    def test_alerts_and_indicators_are_sent_as_the_rules_read_them(self):
        run = self.run_script(ALERTS)
        self.assertRan(run)
        self.assertEqual(run.events(), [
            ("microsoft_defender", {"microsoft_defender": HIGH, "query": "alerts"}),
            ("microsoft_defender", {"microsoft_defender": LOW, "query": "alerts"}),
            ("microsoft_defender", {"microsoft_defender": INDICATOR, "query": "indicators"}),
        ])
        self.assertAskedForAToken(run)
        self.assertEqual([c["url"].split("?")[0] for c in run.calls[1:]], [API + "alerts", API + "indicators"])
        self.assertRegex(run.calls[1]["url"], r"\?\$filter=alertCreationTime\+ge\+\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$")

    def test_the_other_queries_are_sent_as_the_rules_read_them(self):
        run = self.run_script(NON_ALERT)
        self.assertRan(run)
        self.assertEqual(run.events(), [
            ("microsoft_defender", {"microsoft_defender": MACHINE, "query": "machines"}),
            ("microsoft_defender", {"microsoft_defender": DOMAIN_ALERT, "query": "domain"}),
            ("microsoft_defender", {"microsoft_defender": RECOMMENDATION, "query": "recommendations"}),
            ("microsoft_defender", {"microsoft_defender": SCORE, "query": "exposurescore"}),
            ("microsoft_defender", {"microsoft_defender": SOFTWARE, "query": "software"}),
            ("microsoft_defender", {"microsoft_defender": VULNERABILITY, "query": "vulnerabilities"}),
        ])
        # Every query goes to the API the token is for. api.securitycenter.microsoft.us, which the script used to
        # ask for five of them, doesn't exist: the US Government clouds use api-gcc. and api-gov. hosts.
        self.assertAskedForAToken(run)
        self.assertEqual([c["url"] for c in run.calls[1:]], [
            API + "machines", API + "domains/*yourdomain*/alerts", API + "recommendations",
            API + "exposureScore/ByMachineGroups", API + "Software", API + "vulnerabilities/machinesVulnerabilities"])

    def test_every_event_reaches_a_rule_and_every_query_rule_gets_events(self):
        location, queries = rules()
        sent = set()
        for script in (ALERTS, NON_ALERT):
            run = self.run_script(script)
            self.assertRan(run)
            for where, event in run.events():
                # <location> matches anywhere in the event's location, which an agent prefixes with its own
                self.assertIn(location, where)
                wanted = [rid for rid, query in queries.items() if re.search(query, event["query"])]
                self.assertEqual(len(wanted), 1, "query %r is read by rules %s" % (event["query"], wanted))
                self.assertIn("microsoft_defender", event)
                sent.add(event["query"])
        self.assertEqual(sorted(sent), sorted(queries.values()))


if __name__ == "__main__":
    unittest.main()

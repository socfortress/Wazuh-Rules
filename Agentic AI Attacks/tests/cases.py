#!/usr/bin/env python3
"""Test cases for the Agentic AI Attacks rules, injected into a throwaway manager by run_tests.sh.

Suites:
  fixtures     Every event in the upstream tests/sigma/fixtures (true matches and near misses) is built as the
               Wazuh event of each target of its rule (Sysmon for Windows 1/11/13/22, Sysmon for Linux 1/11, web
               access log line) and injected. A case passes when one of that Sigma rule's Wazuh rules is the final
               rule exactly when the converted rule should match. Also checked for every event: the converter's
               boolean form gives the same answer as pySigma's condition tree.
  handwritten  Cases for 210000 (Suricata), 210100 (AWS CloudTrail, with both burst rules) and 210200 (YARA),
               with controls that must stay on their existing rules. Each phase starts with a manager restart.

Outcomes besides pass, reported but not failed: "other_agentic" (another agentic rule took the event first) and
"higher_stock" (a non-agentic rule of a higher level kept it: Wazuh's normal precedence, see README.md).

    python3 -I cases.py --container NAME --upstream DIR [--suite fixtures|handwritten|all] [--out DIR]
"""
import argparse
import importlib.util
import json
import os
import re
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from xml.sax.saxutils import escape

import yaml
from sigma import conditions as C
from sigma import types as T
from sigma.rule import SigmaRule

sys.dont_write_bytecode = True  # loading tools/build_rules.py must not leave __pycache__ in the repository

HERE = Path(__file__).resolve().parent
FOLDER = HERE.parent
PY = "/var/ossec/framework/python/bin/python3"

# Cases that fail because of a decoder outside this folder, reported as "known_decoder_issue" instead of failing.
KNOWN_DECODER_ISSUES = {
    # Sysmon Linux/decoder-linux-sysmon.xml ends each value at \p/Data\p, and OS_Regex matches without case, so a
    # command line with ":/data " (a docker volume, -v name:/data) is cut there and the image name after it is lost.
    ("proc_creation_lnx_xalgorix_agent:3", "lin_proc"),
}


def load_builder():
    spec = importlib.util.spec_from_file_location("build_rules", FOLDER / "tools" / "build_rules.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def inject(container, steps):
    """Run inject.py in the container on these steps; return {key: result}."""
    results = {}
    with tempfile.TemporaryDirectory() as td:
        for start in range(0, len(steps), 400):
            p = os.path.join(td, "steps.json")
            with open(p, "w") as fh:
                json.dump({"steps": steps[start:start + 400]}, fh)
            subprocess.run(["docker", "cp", p, "%s:/tmp/agentic_steps.json" % container], check=True)
            subprocess.run(["docker", "cp", str(HERE / "inject.py"), "%s:/tmp/agentic_inject.py" % container], check=True)
            out = subprocess.run(["docker", "exec", container, PY, "-I", "/tmp/agentic_inject.py",
                                  "/tmp/agentic_steps.json"], capture_output=True, text=True)
            data = json.loads(out.stdout or "{}")
            if isinstance(data, dict):
                sys.exit("inject.py: %s %s" % (data, out.stderr[-500:]))
            results.update((r["key"], r) for r in data)
    return results


def restart(container):
    subprocess.run(["docker", "exec", container, "/var/ossec/bin/wazuh-control", "restart"], capture_output=True,
                   check=True)
    time.sleep(6)


# ---------------------------------------------------------------------------------------------------
# Sigma semantics (same as upstream tests/sigma/run_tests.py) and the converter's DNF
# ---------------------------------------------------------------------------------------------------

def sigma_value(value, actual):
    if isinstance(value, T.SigmaExpansion):
        return any(sigma_value(v, actual) for v in value.values)
    if isinstance(value, T.SigmaNull):
        return actual is None
    if actual is None:
        return False
    if isinstance(value, T.SigmaString):
        rx = "".join(re.escape(p) if isinstance(p, str) else (".*" if p == T.SpecialChars.WILDCARD_MULTI else ".")
                     for p in value.s)
        flags = re.S if isinstance(value, T.SigmaCasedString) else re.S | re.I
        return re.fullmatch(rx, str(actual), flags) is not None
    if isinstance(value, T.SigmaRegularExpression):
        flags = 0
        for f in value.flags:
            flags |= {"IGNORECASE": re.I, "MULTILINE": re.M, "DOTALL": re.S}[f.name]
        return re.search(str(value.regexp), str(actual), flags) is not None
    if isinstance(value, T.SigmaNumber):
        return str(actual) == str(value.number)
    raise NotImplementedError(type(value).__name__)


def sigma_match(node, event):
    if isinstance(node, C.ConditionAND):
        return all(sigma_match(a, event) for a in node.args)
    if isinstance(node, C.ConditionOR):
        return any(sigma_match(a, event) for a in node.args)
    if isinstance(node, C.ConditionNOT):
        return not sigma_match(node.args[0], event)
    if isinstance(node, C.ConditionFieldEqualsValueExpression):
        return sigma_value(node.value, event.get(node.field))
    raise NotImplementedError(type(node).__name__)


def alt_match(alt, actual):
    if actual is None:
        return False
    if alt[0] == "str":
        rx = "".join(re.escape(p) if isinstance(p, str) else (".*" if p == ("*",) else ".") for p in alt[1])
        return re.fullmatch(rx, actual, re.S if alt[2] else re.S | re.I) is not None
    flags = 0
    for f in alt[2]:
        flags |= {"i": re.I, "m": re.M, "s": re.S}[f]
    return re.search(alt[1], actual, flags) is not None


def term_match(term, event):
    return all(any(alt_match(a, event.get(f)) for a in alts) != neg for f, alts, neg in term)


def converted_terms(dnf, target, B):
    """The terms as the generator rendered them for this target (platform pruning applied), skipping dropped ones."""
    out = []
    for term in dnf:
        try:
            B.render_term(term, target)
        except B.Unsupported:
            continue
        kept = []
        for field, alts, neg in term:
            if target["platform"] in ("win", "lin") and field in B.PATH_FIELDS:
                alts = tuple(a for a in alts if B.can_match_path(a, target["platform"]))
                if not alts:
                    continue  # only a negated atom can be empty here
            kept.append((field, alts, neg))
        out.append(tuple(kept))
    return out


# ---------------------------------------------------------------------------------------------------
# Fixture events as Wazuh events
# ---------------------------------------------------------------------------------------------------

DEFAULTS = {
    "win": {"Image": r"C:\Program Files\Vendor\app.exe", "ParentImage": r"C:\Program Files\Vendor\launcher.exe",
            "User": r"TESTDOM\user1", "CurrentDirectory": "C:\\Users\\user1\\"},
    "lin": {"Image": "/usr/bin/true", "ParentImage": "/usr/bin/bash", "User": "user1", "CurrentDirectory": "/home/user1"},
}


def filled(event, tkey):
    """The event with the fields Sysmon always writes, so both Wazuh and the expectation see the same values."""
    ev = {k: (v if isinstance(v, str) else json.dumps(v)) for k, v in event.items() if v is not None}
    d = DEFAULTS["win" if tkey.startswith("win") else "lin"]
    if tkey.endswith("_proc"):
        for k in ("Image", "ParentImage", "User", "CurrentDirectory"):
            ev.setdefault(k, d[k])
        ev.setdefault("CommandLine", ev["Image"])
        ev.setdefault("ParentCommandLine", ev["ParentImage"])
    else:
        ev.setdefault("Image", d["Image"])
        ev.setdefault("User", d["User"])
        if tkey == "win_reg":
            ev.setdefault("Details", "DWORD (0x00000001)")
    return ev


def web_fields(event):
    """The fields the web rules can see. A raw space cannot be in an access log request line: %20."""
    ev = {k: event[k] for k in ("cs-uri-stem", "cs-uri-query", "cs-user-agent", "cs-method") if event.get(k)}
    for k in ("cs-uri-stem", "cs-uri-query"):
        if k in ev:
            ev[k] = ev[k].replace(" ", "%20")
    ev.setdefault("cs-uri-stem", "/")
    ev.setdefault("cs-uri-query", "")
    ev.setdefault("cs-user-agent", "-")
    ev.setdefault("cs-method", "GET")
    return ev


def win_step(ev, tkey, n):
    eid = {"win_proc": "1", "win_file": "11", "win_reg": "13", "win_dns": "22"}[tkey]
    base = {"ruleName": "-", "utcTime": "2026-11-29 10:00:00.000",
            "processGuid": "{6f11ba40-6133-6aef-4e01-%012d}" % n, "processId": str(4000 + n % 1000)}
    if tkey == "win_proc":
        ed = dict(base, image=ev["Image"], fileVersion="-", description="-", product="-", company="-",
                  originalFileName=ev.get("OriginalFileName", "-"), commandLine=ev["CommandLine"],
                  currentDirectory=ev["CurrentDirectory"], user=ev["User"],
                  logonGuid="{6f11ba40-6133-6aef-e703-000000000000}", logonId="0x3e7", terminalSessionId="0",
                  integrityLevel="Medium", hashes="SHA256=" + "0" * 64,
                  parentProcessGuid="{6f11ba40-6133-6aef-4d01-000000000e00}", parentProcessId="4100",
                  parentImage=ev["ParentImage"], parentCommandLine=ev["ParentCommandLine"], parentUser=ev["User"])
    elif tkey == "win_file":
        ed = dict(base, image=ev["Image"], targetFilename=ev["TargetFilename"],
                  creationUtcTime="2026-11-29 10:00:00.000", user=ev["User"])
    elif tkey == "win_reg":
        ed = dict(base, eventType="SetValue", image=ev["Image"], targetObject=ev["TargetObject"],
                  details=ev["Details"], user=ev["User"])
    else:
        ed = dict(base, queryName=ev["QueryName"], queryStatus="0", queryResults="::ffff:203.0.113.10;",
                  image=ev["Image"], user=ev["User"])
    system = {"providerName": "Microsoft-Windows-Sysmon", "providerGuid": "{5770385f-c22a-43e0-bf4c-06f5698ffbd9}",
              "eventID": eid, "version": "5", "level": "4", "task": eid, "opcode": "0",
              "keywords": "0x8000000000000000", "systemTime": "2026-11-29T10:00:00.0000000Z", "processID": "3100",
              "threadID": "4200", "channel": "Microsoft-Windows-Sysmon/Operational", "computer": "ci-host",
              "message": "Sysmon test event"}
    return {"kind": "winevt", "location": "EventChannel", "system": system, "eventdata": ed}


def lin_step(ev, tkey, n):
    eid = "1" if tkey == "lin_proc" else "11"
    head = [("RuleName", "-"), ("UtcTime", "2026-11-29 10:00:00.000"),
            ("ProcessGuid", "{6f11ba40-6133-6aef-4e01-%012d}" % n), ("ProcessId", str(4000 + n % 1000)),
            ("Image", ev["Image"])]
    if tkey == "lin_proc":
        data = head + [("FileVersion", "-"), ("Description", "-"), ("Product", "-"), ("Company", "-"),
                       ("OriginalFileName", "-"), ("CommandLine", ev["CommandLine"]),
                       ("CurrentDirectory", ev["CurrentDirectory"]), ("User", ev["User"]),
                       ("LogonGuid", "{6f11ba40-0000-0000-0000-000000000000}"), ("LogonId", "0"),
                       ("TerminalSessionId", "3"), ("IntegrityLevel", "no level"), ("Hashes", "-"),
                       ("ParentProcessGuid", "{6f11ba40-6133-6aef-4d01-000000000e00}"), ("ParentProcessId", "4100"),
                       ("ParentImage", ev["ParentImage"]), ("ParentCommandLine", ev["ParentCommandLine"]),
                       ("ParentUser", ev["User"])]
    else:
        data = head + [("TargetFilename", ev["TargetFilename"]), ("CreationUtcTime", "2026-11-29 10:00:00.000"),
                       ("User", ev["User"])]
    body = "".join('<Data Name="%s">%s</Data>' % (k, escape(str(v), {'"': "&quot;", "'": "&apos;"})) for k, v in data)
    xml = ('<Event><System><Provider Name="Linux-Sysmon" Guid="{ff032593-a8d3-4f13-b0d6-01fc615a0f97}"/>'
           '<EventID>%s</EventID><Version>5</Version><Level>4</Level><Task>%s</Task><Opcode>0</Opcode>'
           '<Keywords>0x8000000000000000</Keywords><TimeCreated SystemTime="2026-11-29T10:00:00.000000000Z"/>'
           '<EventRecordID>%d</EventRecordID><Correlation/><Execution ProcessID="1234" ThreadID="1234"/>'
           '<Channel>Linux-Sysmon/Operational</Channel><Computer>ci-host</Computer><Security UserId="0"/>'
           '</System><EventData>%s</EventData></Event>') % (eid, eid, n, body)
    return {"kind": "text", "location": "/var/log/syslog", "event": "Nov 29 10:00:00 ci-host sysmon: " + xml}


def web_step(ev, n):
    q = ev["cs-uri-query"]
    url = ev["cs-uri-stem"] + ("?" + q if q else "")
    line = '203.0.113.%d - - [29/Nov/2026:10:00:%02d +0000] "%s %s HTTP/1.1" 200 %d "-" "%s"' % (
        n % 250 + 1, n % 60, ev["cs-method"], url, 1000 + n, ev["cs-user-agent"].replace('"', '\\"'))
    return {"kind": "text", "location": "/var/log/apache2/access.log", "event": line}


def run_fixtures(args, B):
    up = Path(args.upstream)
    idmap = json.loads((FOLDER / "tools" / "id_map.json").read_text())
    rules = {p.stem: p for p in B.upstream_rules(up)}
    steps, meta, mismatches = [], [], []
    for fx in sorted((up / "tests" / "sigma" / "fixtures").glob("*.jsonl")):
        path = rules.get(fx.stem)
        if path is None:
            continue
        doc = next((d for d in yaml.safe_load_all(path.read_text()) if d and "correlation" not in d
                    and "detection" in d), None)
        targets = B.targets_for(doc)[0] if doc else []
        if not targets:
            continue
        rule = SigmaRule.from_dict(doc)
        dnf = []
        for cond in rule.detection.parsed_condition:
            dnf.extend(t for t in B.to_dnf(cond.parsed) if t not in dnf)
        dnf = B.absorb(dnf)
        level = B.LEVELS.get(str(doc.get("level", "medium")).lower(), 10)
        for ln, line in enumerate(fx.read_text().splitlines(), 1):
            if not line.strip():
                continue
            case = json.loads(line)
            sig = any(sigma_match(c.parsed, case["event"]) for c in rule.detection.parsed_condition)
            mine = any(term_match(t, case["event"]) for t in dnf)
            if sig != mine:
                mismatches.append("%s:%d %r sigma=%s converter=%s" % (fx.stem, ln, case["name"], sig, mine))
            for tkey in targets:
                target = B.TARGETS[tkey]
                if tkey == "web":
                    ev = web_fields(case["event"])
                    step = web_step(ev, len(steps))
                else:
                    ev = filled(case["event"], tkey)
                    step = (win_step if tkey.startswith("win") else lin_step)(ev, tkey, len(steps))
                step["key"] = "f%d" % len(steps)
                ids = {v for k, v in idmap.items() if k.startswith("%s:%s:" % (doc["id"], tkey))}
                expected = any(term_match(t, ev) for t in converted_terms(dnf, target, B))
                steps.append(step)
                meta.append({"key": step["key"], "case": "%s:%d" % (fx.stem, ln), "name": case["name"],
                             "target": tkey, "expected": expected, "ids": ids, "level": level})
    print("[fixtures] %d events; converter vs pySigma mismatches: %d" % (len(steps), len(mismatches)))
    for m in mismatches:
        print("  MISMATCH " + m)
    res = inject(args.container, steps)
    counts, failures, notes, rows = {}, [], [], []
    for m in meta:
        r = res.get(m["key"], {})
        rid = r.get("rule_id")
        fired = rid is not None and int(rid) in m["ids"]
        if r.get("error"):
            outcome = "fail"
        elif fired == m["expected"]:
            outcome = "pass"
        elif m["expected"] and "agentic_ai" in r.get("groups", []):
            outcome = "other_agentic"
        elif m["expected"] and r.get("level") is not None and int(r["level"]) > m["level"]:
            outcome = "higher_stock"
        elif (m["case"], m["target"]) in KNOWN_DECODER_ISSUES:
            outcome = "known_decoder_issue"
        else:
            outcome = "fail"
        counts[(m["target"], outcome)] = counts.get((m["target"], outcome), 0) + 1
        line = "  %s %s [%s] %r: expected %s, got %s/%s %s" % (outcome, m["case"], m["target"], m["name"],
                                                              "match" if m["expected"] else "no match", rid,
                                                              r.get("level"), r.get("error") or r.get("description") or "")
        (failures if outcome == "fail" else notes if outcome != "pass" else rows).append(line)
    for t in sorted({k[0] for k in counts}):
        print("  %-9s %s" % (t, ", ".join("%s %d" % (o, n) for (tt, o), n in sorted(counts.items()) if tt == t)))
    for line in notes + failures:
        print(line)
    return len(failures) + len(mismatches), len(meta)


# ---------------------------------------------------------------------------------------------------
# Hand-written files
# ---------------------------------------------------------------------------------------------------

EVE, AWS, AR = "/var/log/suricata/eve.json", "Wazuh-AWS", "/var/ossec/logs/active-responses.log"


def eve(n, sid, sig, severity, meta=None):
    alert = {"action": "allowed", "gid": 1, "signature_id": sid, "rev": 1, "signature": sig,
             "category": "Misc activity", "severity": severity}
    if meta is not None:
        alert["metadata"] = meta
    return json.dumps({"timestamp": "2026-11-29T10:00:%02d.%06d+0000" % (n % 60, n), "flow_id": 1000 + n,
                       "event_type": "alert", "src_ip": "203.0.113.5", "src_port": 51515, "dest_ip": "10.0.0.5",
                       "dest_port": 80, "proto": "TCP", "alert": alert}, separators=(",", ":"))


def ct(n, source, name, arn="arn:aws:iam::111122223333:user/ci-agent", code=None, ua="aws-cli/2.17", message=None,
       request=None):
    a = {"eventVersion": "1.08", "userIdentity": {"type": "IAMUser", "arn": arn, "accountId": "111122223333"},
         "eventTime": "2026-11-29T10:00:%02dZ" % (n % 60), "eventSource": source, "eventName": name,
         "awsRegion": "us-east-1", "sourceIPAddress": "203.0.113.9", "userAgent": ua, "eventID": "evt-%06d" % n,
         "source": "cloudtrail", "log_info": {"aws_account_alias": "", "log_file": "x.json.gz", "s3bucket": "ci"}}
    for k, v in (("errorCode", code), ("errorMessage", message), ("requestParameters", request)):
        if v is not None:
            a[k] = v
    return json.dumps({"integration": "aws", "aws": a}, separators=(",", ":"))


def handwritten_phases():
    low = {"confidence": ["Low"], "malware_family": ["Cairn"], "mitre_technique_id": ["T1594"]}
    high = {"confidence": ["High"], "malware_family": ["ARTEX"]}
    med = {"confidence": ["Medium"]}
    suricata = [
        ("TD low confidence, severity 3", EVE, eve(1, 3801010, "TD Claude Code WebFetch user agent", 3, low), "210002", 7),
        ("TD high confidence, severity 1 (100004 claims first)", EVE, eve(2, 3800001, "TD ARTEX user agent artex-<role>/1.0", 1, high), "210001", 12),
        ("TD medium confidence, severity 2 (ties 100003)", EVE, eve(3, 3800500, "TD ARTEX reported address (outbound)", 2, med), "210000", 10),
        ("TD alert without metadata", EVE, eve(4, 3801040, "TD WSUS admin or sync web service requested", 1), "210000", 10),
        ("TD high confidence as a plain string", EVE, eve(5, 3800020, "TD ARTEX placeholder probe path", 1, {"confidence": "High"}), "210001", 12),
        ("control: ET alert stays 100004", EVE, eve(6, 2010935, "ET SCAN Suspicious inbound to MSSQL port 1433", 1, high), "100004", 12),
        ("control: TD prefix with a local SID", EVE, eve(7, 1000001, "TD local test rule", 2, high), "100003", 10),
        ("control: TD SID range without the TD prefix", EVE, eve(8, 3800002, "ARTEX look-alike from another ruleset", 3, high), "100005", 5),
    ]
    aws = [
        ("DryRun, event name in the CDB list (80202, 80203)", AWS, ct(1, "ec2.amazonaws.com", "RunInstances", arn="arn:aws:iam::111122223333:user/s1", code="Client.DryRunOperation"), "210100", 4),
        ("DryRun, event name not in the list (80200)", AWS, ct(2, "ec2.amazonaws.com", "DescribeInstances", arn="arn:aws:iam::111122223333:user/s2", code="Client.DryRunOperation"), "210100", 4),
        ("AccessDenied on CreateUser (80250)", AWS, ct(3, "iam.amazonaws.com", "CreateUser", arn="arn:aws:iam::111122223333:user/d1", code="AccessDenied"), "210101", 5),
        ("UnauthorizedOperation on ListBuckets (80200)", AWS, ct(4, "s3.amazonaws.com", "ListBuckets", arn="arn:aws:iam::111122223333:user/d2", code="Client.UnauthorizedOperation"), "210101", 5),
        ("ARTEX user agent", AWS, ct(5, "sts.amazonaws.com", "GetCallerIdentity", ua="artex-readonly/1.0"), "210102", 12),
        ("ARTEX user agent on a denied call", AWS, ct(6, "iam.amazonaws.com", "CreateUser", ua="Mozilla/5.0 (ARTEX)", code="AccessDenied"), "210102", 12),
        ("Cognito SignUp, error names custom:isAdmin", AWS, ct(7, "cognito-idp.amazonaws.com", "SignUp", code="InvalidParameterException", message="Attributes did not conform to the schema: custom:isAdmin: Attribute does not exist in the schema."), "210103", 12),
        ("Cognito SignUp asking for custom:isAdmin", AWS, ct(8, "cognito-idp.amazonaws.com", "SignUp", request={"clientId": "abc", "userAttributes": [{"name": "email", "value": "HIDDEN"}, {"name": "custom:isAdmin", "value": "HIDDEN"}]}), "210104", 12),
        ("near miss: ordinary Cognito SignUp", AWS, ct(9, "cognito-idp.amazonaws.com", "SignUp", request={"clientId": "abc", "userAttributes": [{"name": "email", "value": "HIDDEN"}]}), "not 2101", None),
        ("FilterLogEvents for AKIA", AWS, ct(10, "logs.amazonaws.com", "FilterLogEvents", request={"logGroupName": "/app", "filterPattern": "?password ?AKIA"}), "210105", 10),
        ("near miss: FilterLogEvents for ERROR", AWS, ct(11, "logs.amazonaws.com", "FilterLogEvents", request={"logGroupName": "/app", "filterPattern": "ERROR"}), "not 2101", None),
        ("control: ConsoleLogin stays 80253", AWS, ct(12, "signin.amazonaws.com", "ConsoleLogin"), "80253", 3),
    ]
    burst = []
    for i, nm in enumerate(["RunInstances", "CreateKeyPair", "AuthorizeSecurityGroupIngress", "DescribeInstances",
                            "CreateVolume", "CreateSnapshot", "ModifyInstanceAttribute", "CreateSecurityGroup",
                            "AllocateAddress", "CreateVpc"]):
        burst.append(("DryRun burst %d/10" % (i + 1), AWS, ct(100 + i, "ec2.amazonaws.com", nm, arn="arn:aws:iam::111122223333:user/burst", code="Client.DryRunOperation"),
                      "210110" if i == 9 else "210100", 12 if i == 9 else 4))
    for i in range(10):
        burst.append(("two identities interleaved, 5 each (%d)" % i, AWS, ct(200 + i, "ec2.amazonaws.com", "RunInstances", arn="arn:aws:iam::111122223333:user/iac-%d" % (i % 2), code="Client.DryRunOperation"), "210100", 4))
    sweep = []
    apis = [("iam", "ListUsers"), ("iam", "ListRoles"), ("iam", "CreateUser"), ("s3", "ListBuckets"),
            ("ec2", "DescribeInstances"), ("ec2", "DescribeVpcs"), ("kms", "ListKeys"), ("secretsmanager", "ListSecrets"),
            ("lambda", "ListFunctions"), ("rds", "DescribeDBInstances"), ("dynamodb", "ListTables"), ("sns", "ListTopics"),
            ("sqs", "ListQueues"), ("logs", "DescribeLogGroups"), ("ssm", "DescribeParameters")]
    for i, (svc, nm) in enumerate(apis):
        sweep.append(("denied sweep %d/15 (%s)" % (i + 1, nm), AWS, ct(300 + i, svc + ".amazonaws.com", nm, arn="arn:aws:iam::111122223333:user/sweep", code="AccessDenied"),
                      "210111" if i == 14 else "210101", 12 if i == 14 else 5))
    for i in range(20):
        sweep.append(("one API retried 20 times (%d)" % i, AWS, ct(400 + i, "s3.amazonaws.com", "ListBuckets", arn="arn:aws:iam::111122223333:user/retry", code="AccessDenied"), "210101", 5))
    yara = [
        ("ThreatDefence YARA, medium confidence", AR, 'wazuh-yara: info: ARTEX_Operator_Binary_Strings [description="ARTEX operator binary or worker",author="ThreatDefence",confidence="medium"] /opt/tools/artex-worker', "210200", 12),
        ("ThreatDefence YARA, low confidence", AR, 'wazuh-yara: info: Cairn_Prompt_Text [description="Cairn prompt text",author="ThreatDefence",confidence="low"] /home/op/notes.txt', "210201", 7),
        ("control: other YARA author stays 200103", AR, 'wazuh-yara: info: Hacktool_Strings_p0wnedShell [description="p0wnedShell Runspace Post Exploitation Toolkit",author="Florian Roth"] /tmp/p0wned.cs', "200103", 12),
    ]
    return [("suricata", suricata), ("aws", aws), ("aws_dryrun_burst", burst), ("aws_denied_sweep", sweep), ("yara", yara)]


def run_handwritten(args):
    fails = total = 0
    for name, cases in handwritten_phases():
        restart(args.container)
        steps = [{"key": "%s-%d" % (name, i), "kind": "text", "location": c[1], "event": c[2]} for i, c in enumerate(cases)]
        res = inject(args.container, steps)
        print("[handwritten] %s" % name)
        for i, (title, _, _, want, level) in enumerate(cases):
            r = res.get("%s-%d" % (name, i), {})
            rid = r.get("rule_id")
            if want.startswith("not "):
                ok = not r.get("error") and (rid is None or not rid.startswith(want[4:]))
            else:
                ok = rid == want and r.get("level") == level
            total += 1
            fails += not ok
            print("  %s %-58s got %s/%s, want %s/%s" % ("pass" if ok else "FAIL", title[:58], rid, r.get("level"), want, level))
    return fails, total


def main():
    ap = argparse.ArgumentParser(description="Agentic AI Attacks rule tests (run by run_tests.sh)")
    ap.add_argument("--container", required=True)
    ap.add_argument("--upstream", help="clone of agentic-attack-detections (fixtures suite)")
    ap.add_argument("--suite", default="all", choices=["all", "fixtures", "handwritten"])
    args = ap.parse_args()
    B = load_builder()
    fails = total = 0
    if args.suite in ("all", "fixtures"):
        if not args.upstream:
            sys.exit("--upstream is required for the fixtures suite")
        restart(args.container)
        f, t = run_fixtures(args, B)
        fails, total = fails + f, total + t
    if args.suite in ("all", "handwritten"):
        f, t = run_handwritten(args)
        fails, total = fails + f, total + t
    print("TOTAL: %d cases, %d failures" % (total, fails))
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())

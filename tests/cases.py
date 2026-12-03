#!/usr/bin/env python3
"""Test cases for the 202000-202799 rules and the Sysmon Event 29 rules (109212, 128101-128114), injected into a
throwaway manager by run_tests.sh.

Every rule in these files has at least one case that must end on it, at its level. Near misses must not end on the
rule, and controls must stay on the stock or SOCFortress rule they ended on before. Events go through analysisd's
queue socket the way the agent and the cloud modules deliver them (inject.py, shared with Agentic AI Attacks), so
they take the production decode path.

Each phase starts with a manager restart, so frequency rules count only that phase's events.

    python3 -I tests/cases.py --container NAME [--phase NAME ...] [--list]
"""
import argparse
import json
import os
import re
import subprocess
import sys
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parent
INJECT = REPO / "Agentic AI Attacks" / "tests" / "inject.py"
PY = "/var/ossec/framework/python/bin/python3"

N = [0]


def nxt():
    N[0] += 1
    return N[0]


# ---------------------------------------------------------------------------------------------------
# Windows events (inject.py builds the agent's eventchannel message from these)
# ---------------------------------------------------------------------------------------------------

SYSMON = {"providerName": "Microsoft-Windows-Sysmon", "providerGuid": "{5770385f-c22a-43e0-bf4c-06f5698ffbd9}",
          "version": "5", "level": "4", "opcode": "0", "keywords": "0x8000000000000000",
          "channel": "Microsoft-Windows-Sysmon/Operational"}
AUDIT_CHANNEL = {"providerName": "Microsoft-Windows-Security-Auditing", "providerGuid": "{54849625-5478-4994-a5ba-3e3b0328c30d}",
            "version": "0", "level": "0", "opcode": "0", "keywords": "0x8020000000000000", "channel": "Security"}
SCM = {"providerName": "Service Control Manager", "providerGuid": "{555908d1-a6d7-4695-8e1e-26931d2012f4}",
       "version": "0", "level": "4", "opcode": "0", "keywords": "0x8080000000000000", "channel": "System"}

SAMPLE_ACCOUNT = r"CONTOSO\alice"
PS = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"
CMD = r"C:\Windows\System32\cmd.exe"
CLAUDE_DIR = r"C:\Program Files\WindowsApps\Claude_6.28899.6.0_x64__pzs8sxrjxfjjc\app"
CLAUDE = CLAUDE_DIR + r"\claude.exe"
COWORK = CLAUDE_DIR + r"\resources\cowork-svc.exe"
NODE = r"C:\Program Files\nodejs\node.exe"


def winevt(head, eid, task, eventdata, computer="ws01.contoso.local"):
    n = nxt()
    system = dict(head, eventID=str(eid), task=str(task), systemTime="2026-12-02T10:%02d:%02d.0000000Z" % (n // 60 % 60, n % 60),
                  processID="3100", threadID="4200", computer=computer, message="test event %d" % n)
    return {"kind": "winevt", "location": "EventChannel", "system": system, "eventdata": eventdata}


def guid(n):
    return "{6f11ba40-6133-6aef-4e01-%012d}" % n


def proc(image, cmdline, parent=r"C:\Windows\explorer.exe", parent_cmd=None, ofn="-", rule="-"):
    return winevt(SYSMON, 1, 1, {
        "ruleName": rule, "utcTime": "2026-12-02 10:00:00.000", "processGuid": guid(N[0]), "processId": "4321",
        "image": image, "fileVersion": "-", "description": "-", "product": "-", "company": "-",
        "originalFileName": ofn, "commandLine": cmdline, "currentDirectory": "C:\\Users\\alice\\", "user": SAMPLE_ACCOUNT,
        "logonGuid": "{6f11ba40-6133-6aef-e703-000000000000}", "logonId": "0x3e7", "terminalSessionId": "1",
        "integrityLevel": "Medium", "hashes": "SHA256=" + "0" * 64, "parentProcessGuid": guid(999999),
        "parentProcessId": "4100", "parentImage": parent, "parentCommandLine": parent_cmd or parent,
        "parentUser": SAMPLE_ACCOUNT})


def remote_thread(source, target):
    return winevt(SYSMON, 8, 8, {
        "ruleName": "-", "utcTime": "2026-12-02 10:00:00.000", "sourceProcessGuid": guid(1), "sourceProcessId": "4321",
        "sourceImage": source, "targetProcessGuid": guid(2), "targetProcessId": "1234", "targetImage": target,
        "newThreadId": "777", "startAddress": "0x00007FF8A1B20000", "startModule": "-", "startFunction": "-",
        "sourceUser": SAMPLE_ACCOUNT, "targetUser": SAMPLE_ACCOUNT})


def access(source, target, mask, rule="-"):
    return winevt(SYSMON, 10, 10, {
        "ruleName": rule, "utcTime": "2026-12-02 10:00:00.000", "sourceProcessGUID": guid(1), "sourceProcessId": "4321",
        "sourceThreadId": "4400", "sourceImage": source, "targetProcessGUID": guid(2), "targetProcessId": "700",
        "targetImage": target, "grantedAccess": mask, "callTrace": r"C:\Windows\SYSTEM32\ntdll.dll+9d4c4|UNKNOWN(0)",
        "sourceUser": SAMPLE_ACCOUNT, "targetUser": r"NT AUTHORITY\SYSTEM"})


def filecreate(image, target, rule="-"):
    return winevt(SYSMON, 11, 11, {
        "ruleName": rule, "utcTime": "2026-12-02 10:00:00.000", "processGuid": guid(1), "processId": "4321",
        "image": image, "targetFilename": target, "creationUtcTime": "2026-12-02 10:00:00.000", "user": SAMPLE_ACCOUNT})


def fileexec(image, target, rule="-", user=SAMPLE_ACCOUNT, eid=29):
    """Sysmon Event 29, FileExecutableDetected (Sysmon 15.0+): an executable file written. Its fields, in order."""
    return winevt(SYSMON, eid, eid, {
        "ruleName": rule, "utcTime": "2026-12-02 10:00:00.000", "processGuid": guid(1), "processId": "4321",
        "user": user, "image": image, "targetFilename": target,
        "hashes": "SHA1=%s,MD5=%s,SHA256=%s,IMPHASH=%s" % ("1" * 40, "2" * 32, "3" * 64, "4" * 32)})


def regset(image, key, details):
    return winevt(SYSMON, 13, 13, {
        "ruleName": "-", "eventType": "SetValue", "utcTime": "2026-12-02 10:00:00.000", "processGuid": guid(1),
        "processId": "4321", "image": image, "targetObject": key, "details": details, "user": SAMPLE_ACCOUNT})


LSASS = r"C:\Windows\system32\lsass.exe"


def tgs(service, enc, ip="::ffff:10.0.5.21", user="alice@CONTOSO.LOCAL"):
    return winevt(AUDIT_CHANNEL, 4769, 14337, {
        "targetUserName": user, "targetDomainName": "CONTOSO.LOCAL", "serviceName": service,
        "serviceSid": "S-1-5-21-1-2-3-1105", "ticketOptions": "0x40810000", "ticketEncryptionType": enc,
        "ipAddress": ip, "ipPort": "50123", "status": "0x0", "logonGuid": "{00000000-0000-0000-0000-000000000000}",
        "transmittedServices": "-"}, computer="dc01.contoso.local")


def tgt(user, preauth):
    return winevt(AUDIT_CHANNEL, 4768, 14339, {
        "targetUserName": user, "targetDomainName": "CONTOSO", "targetSid": "S-1-5-21-1-2-3-1107",
        "serviceName": "krbtgt", "serviceSid": "S-1-5-21-1-2-3-502", "ticketOptions": "0x40810010", "status": "0x0",
        "ticketEncryptionType": "0x17", "preAuthType": preauth, "ipAddress": "::ffff:10.0.5.30", "ipPort": "50200",
        "certIssuerName": "", "certSerialNumber": "", "certThumbprint": ""}, computer="dc01.contoso.local")


DRS_ALL = "%%7688\r\n\t\t{1131f6ad-9c07-11d1-f79f-00c04fc2dcd2}\r\n\t{19195a5b-6da0-11d0-afd3-00c04fd930c9}"


def dsaccess(subject, props=DRS_ALL):
    return winevt(AUDIT_CHANNEL, 4662, 14080, {
        "subjectUserSid": "S-1-5-21-1-2-3-1120", "subjectUserName": subject, "subjectDomainName": "CONTOSO",
        "subjectLogonId": "0x5a1c2", "objectServer": "DS", "objectType": "%{19195a5b-6da0-11d0-afd3-00c04fd930c9}",
        "objectName": "%{6b2d4c1e-1f1a-4c3e-9d2b-1a2b3c4d5e6f}", "operationType": "Object Access",
        "handleId": "0x0", "accessList": "%%7688\r\n\t\t\t\t", "accessMask": "0x100", "properties": props,
        "additionalInfo": "-", "additionalInfo2": ""}, computer="dc01.contoso.local")


def logon(ltype, process, package):
    return winevt(AUDIT_CHANNEL, 4624, 12544, {
        "subjectUserSid": "S-1-5-21-1-2-3-1104", "subjectUserName": "alice", "subjectDomainName": "CONTOSO",
        "subjectLogonId": "0x3e7", "targetUserSid": "S-1-5-21-1-2-3-1104", "targetUserName": "alice",
        "targetDomainName": "CONTOSO", "targetLogonId": "0x8d1f2", "logonType": ltype, "logonProcessName": process,
        "authenticationPackageName": package, "workstationName": "WS01", "logonGuid": "{00000000-0000-0000-0000-000000000000}",
        "transmittedServices": "-", "lmPackageName": "-", "keyLength": "0", "processId": "0x2c4",
        "processName": r"C:\Windows\System32\svchost.exe", "ipAddress": "-", "ipPort": "-",
        "impersonationLevel": "%%1833"})


def service(name, path, account="LocalSystem"):
    return winevt(SCM, 7045, 0, {"serviceName": name, "imagePath": path, "serviceType": "user mode service",
                                 "startType": "auto start", "accountName": account})


# ---------------------------------------------------------------------------------------------------
# Cloud module events (JSON lines, as the modules send them)
# ---------------------------------------------------------------------------------------------------

def line(location, obj):
    return {"kind": "text", "location": location, "event": json.dumps(obj, separators=(",", ":"))}


def ct(name, source="iam.amazonaws.com", arn="arn:aws:iam::111122223333:user/alice", utype="IAMUser", code=None,
       request=None, response=None, extra=None):
    n = nxt()
    a = {"eventVersion": "1.08", "userIdentity": {"type": utype, "arn": arn, "accountId": "111122223333",
                                                    "principalId": "AIDAEXAMPLE%04d" % n},
         "eventTime": "2026-12-02T10:%02d:%02dZ" % (n // 60 % 60, n % 60), "eventSource": source, "eventName": name,
         "awsRegion": "us-east-1", "sourceIPAddress": "203.0.113.9", "userAgent": "aws-cli/2.17",
         "eventID": "evt-%06d" % n, "eventType": "AwsApiCall", "recipientAccountId": "111122223333",
         "source": "cloudtrail", "log_info": {"aws_account_alias": "", "log_file": "ct-%d.json.gz" % n, "s3bucket": "trail"}}
    for k, v in (("errorCode", code), ("requestParameters", request), ("responseElements", response)):
        if v is not None:
            a[k] = v
    if extra:
        a.update(extra)
        if "userIdentity" in extra:
            a["userIdentity"] = dict({"type": utype, "arn": arn, "accountId": "111122223333"}, **extra["userIdentity"])
    return line("Wazuh-AWS", {"integration": "aws", "aws": a})


def console(result, mfa="Yes", utype="IAMUser", arn="arn:aws:iam::111122223333:user/alice"):
    extra = {"additionalEventData": {"MFAUsed": mfa, "LoginTo": "https://console.aws.amazon.com/"},
             "eventType": "AwsConsoleSignIn"}
    return ct("ConsoleLogin", "signin.amazonaws.com", arn=arn, utype=utype, response={"ConsoleLogin": result},
              extra=extra)


def guardduty(severity, ftype, action="NETWORK_CONNECTION"):
    n = nxt()
    a = {"source": "guardduty", "schemaVersion": "2.0", "accountId": "111122223333", "region": "us-east-1",
         "id": "gd-%06d" % n, "type": ftype, "severity": severity, "title": "%s finding %d" % (ftype, n),
         "resource": {"resourceType": "Instance"}, "service": {"action": {"actionType": action}, "count": 1},
         "log_info": {"log_file": "gd-%d.jsonl.gz" % n, "s3bucket": "gd"}}
    return line("Wazuh-AWS", {"integration": "aws", "aws": a})


def securityhub(control, status, label, state="ACTIVE"):
    n = nxt()
    a = {"source": "securityhub", "finding": {"Id": "arn:aws:securityhub:us-east-1:111122223333:finding/%d" % n,
                                              "Title": "Control %s check %d" % (control, n),
                                              "Compliance": {"SecurityControlId": control, "Status": status},
                                              "RecordState": state, "Severity": {"Label": label},
                                              "Workflow": {"Status": "NEW"}}}
    return line("Wazuh-AWS", {"integration": "aws", "aws": a})


def gh(action, **fields):
    n = nxt()
    g = {"action": action, "actor": "alice", "org": "contoso", "repo": "contoso/payments-api",
         "@timestamp": 1796210000000 + n, "created_at": 1796210000000 + n, "_document_id": "doc-%06d" % n}
    g.update(fields)
    return line("github", {"integration": "github", "github": g})


def gcp(method, service="cloudresourcemanager.googleapis.com", resource="projects/acme-prod", severity="NOTICE",
        policy_delta=None, request=None, rtype="project", labels=None, principal="alice@acme.example"):
    n = nxt()
    p = {"@type": "type.googleapis.com/google.cloud.audit.AuditLog", "serviceName": service, "methodName": method,
         "resourceName": resource, "authenticationInfo": {"principalEmail": principal},
         "authorizationInfo": [{"resource": resource, "permission": "x.y.z", "granted": True}],
         "requestMetadata": {"callerIp": "203.0.113.20"}}
    if policy_delta is not None:
        p["serviceData"] = {"@type": "type.googleapis.com/google.iam.v1.logging.AuditData", "policyDelta": policy_delta}
    if request is not None:
        p["request"] = request
    g = {"insertId": "ins-%06d" % n, "logName": "projects/acme-prod/logs/cloudaudit.googleapis.com%2Factivity",
         "protoPayload": p, "resource": {"type": rtype, "labels": labels or {"project_id": "acme-prod"}},
         "severity": severity, "timestamp": "2026-12-02T10:00:%02dZ" % (n % 60)}
    return line("gcp-pubsub", {"integration": "gcp", "gcp": g})


def binding(action, role, member):
    return {"bindingDeltas": [{"action": action, "role": role, "member": member}]}


def scc(cls, severity, state="ACTIVE", mute="UNMUTED", category="PUBLIC_BUCKET_ACL"):
    n = nxt()
    g = {"notificationConfigName": "organizations/1/notificationConfigs/wazuh",
         "finding": {"name": "organizations/1/sources/2/findings/f%06d" % n, "category": category,
                     "findingClass": cls, "severity": severity, "state": state, "mute": mute,
                     "resourceName": "//storage.googleapis.com/acme-public", "eventTime": "2026-12-02T10:00:00Z"}}
    return line("gcp-pubsub", {"integration": "gcp", "gcp": g})


def dns_servfail():
    n = nxt()
    g = {"insertId": "dns-%06d" % n, "logName": "projects/acme-prod/logs/dns.googleapis.com%2Fdns_queries",
         "jsonPayload": {"queryName": "host%d.acme.example." % n, "queryType": "A", "responseCode": "SERVFAIL",
                         "sourceIP": "10.10.0.5", "protocol": "UDP", "vmInstanceName": "web-1"},
         "resource": {"type": "dns_query", "labels": {"location": "us-central1", "project_id": "acme-prod",
                                                      "source_type": "gce-vm", "target_type": "private-zone"}},
         "severity": "INFO", "timestamp": "2026-12-02T10:00:%02dZ" % (n % 60)}
    return line("gcp-pubsub", {"integration": "gcp", "gcp": g})


def o365(operation, record_type=1, workload="Exchange", result="True", user="alice@contoso.com", **fields):
    n = nxt()
    o = {"CreationTime": "2026-12-02T10:00:%02d" % (n % 60), "Id": "00000000-0000-0000-0000-%012d" % n,
         "Operation": operation, "OrganizationId": "11111111-2222-3333-4444-555555555555", "RecordType": record_type,
         "ResultStatus": result, "UserKey": "1003200000000001", "UserType": 2, "Version": 1, "Workload": workload,
         "ClientIP": "203.0.113.30", "ObjectId": "bob@contoso.com", "UserId": user, "Subscription": "Audit.Exchange"}
    o.update(fields)
    return line("office365", {"integration": "office365", "office365": o})


def params(*pairs):
    return [{"Name": k, "Value": v} for k, v in pairs]


def modprops(*triples):
    return [{"Name": k, "NewValue": v, "OldValue": old} for k, v, old in triples]


def aad(operation, result="Success", user="admin@contoso.com", **fields):
    return o365(operation, record_type=8, workload="AzureActiveDirectory", result=result, user=user,
                Subscription="Audit.AzureActiveDirectory", **fields)


def dlp(record_type, severity, sit, meta):
    pd = [{"PolicyId": "p1", "PolicyName": "Sensitive data", "Rules": [{
        "RuleId": "r1", "RuleName": "High volume", "Severity": severity, "Actions": ["NotifyUser"],
        "ConditionsMatched": {"SensitiveInformation": [{"SensitiveInformationTypeName": sit, "Count": 3,
                                                        "Confidence": 85}]}}]}]
    workload = "Exchange" if record_type == 13 else "SharePoint"
    return o365("DlpRuleMatch", record_type=record_type, workload=workload, result="", PolicyDetails=pd,
                IncidentId="inc-%d" % N[0], Subscription="DLP.All", **meta)


def risk(event_type, level, state, rel="riskDetections", upn="alice@contoso.com"):
    n = nxt()
    m = {"resource": "identityProtection", "relationship": rel, "scan_id": n, "id": "rd-%06d" % n,
         "riskEventType": event_type, "riskLevel": level, "riskState": state, "riskDetail": "none",
         "detectionTimingType": "realtime", "activity": "signin", "ipAddress": "203.0.113.40",
         "activityDateTime": "2026-12-02T10:00:00Z", "userPrincipalName": upn, "tenant_identifier": "contoso"}
    return line("ms-graph", {"integration": "ms-graph", "ms-graph": m})


# ---------------------------------------------------------------------------------------------------
# Cases: (title, step, want, level). want is a rule ID, "not PREFIX" (must not end on a rule starting with
# PREFIX) or "none" (must not alert: level 0 or no rule).
# ---------------------------------------------------------------------------------------------------

def windows():
    return [
        ("LSASS 0x1fffff by procdump", access(r"C:\Users\alice\Downloads\procdump64.exe", LSASS, "0x1FFFFF"), "202000", 14),
        ("LSASS 0x1fffff, SOCFortress RuleName set (109101)", access(r"C:\Users\alice\Downloads\procdump64.exe", LSASS, "0x1fffff", rule="technique_id=T1003,technique_name=Credential Dumping"), "202000", 14),
        ("near miss: LSASS 0x1fffff by a product in Program Files", access(r"C:\Program Files\Vendor\agent.exe", LSASS, "0x1fffff"), "not 20200", None),
        ("near miss: LSASS 0x1fffff by Sysmon64", access(r"C:\Windows\Sysmon64.exe", LSASS, "0x1fffff"), "not 20200", None),
        ("LSASS 0x1010 by rundll32 (beats stock 92900)", access(r"C:\Windows\System32\rundll32.exe", LSASS, "0x1010"), "202001", 14),
        ("comsvcs MiniDump through rundll32", proc(r"C:\Windows\System32\rundll32.exe", r"rundll32.exe C:\Windows\System32\comsvcs.dll, MiniDump 712 C:\Users\Public\l.dmp full", ofn="RUNDLL32.EXE"), "202002", 14),
        ("comsvcs MiniDump, SOCFortress RuleName rundll32 (100110)", proc(r"C:\Windows\System32\rundll32.exe", r"rundll32.exe comsvcs.dll MiniDump 712 C:\temp\x.bin full", ofn="RUNDLL32.EXE", rule="technique_id=T1218.002,technique_name=rundll32.exe"), "202002", 14),
        ("comsvcs MiniDump started by WMI (stock 92069 claims at 0)", proc(r"C:\Windows\System32\rundll32.exe", r"rundll32 comsvcs.dll,#24 MiniDump 712 C:\temp\y.bin full", parent=r"C:\Windows\System32\wbem\WmiPrvSE.exe", ofn="RUNDLL32.EXE"), "202002", 14),
        ("memory dump written by procdump", filecreate(r"C:\Users\alice\Downloads\procdump64.exe", r"C:\Users\Public\lsass.dmp"), "202003", 12),
        ("near miss: memory dump written by WerFault", filecreate(r"C:\Windows\System32\WerFault.exe", r"C:\ProgramData\Microsoft\Windows\WER\Temp\app.dmp"), "not 20200", None),
        ("mavinject /INJECTRUNNING", proc(r"C:\Windows\System32\mavinject.exe", r"mavinject.exe 4120 /INJECTRUNNING C:\Users\Public\x.dll"), "202004", 12),
        ("remote thread into notepad.exe", remote_thread(r"C:\Users\alice\AppData\Local\Temp\inj.exe", r"C:\Windows\System32\notepad.exe"), "202005", 12),
        ("control: remote thread into explorer.exe stays stock 92400", remote_thread(r"C:\Users\alice\AppData\Local\Temp\inj.exe", r"C:\Windows\explorer.exe"), "92400", 12),
        ("near miss: remote thread from csrss.exe", remote_thread(r"C:\Windows\System32\csrss.exe", r"C:\Windows\explorer.exe"), "not 20200", None),
    ]


def active_directory():
    cases = [
        ("4769 AES ticket from IPv4 (stock 92651, level 0)", tgs("svc_sql", "0x12"), "none", None),
        ("4769 AES ticket from loopback (202100, level 0)", tgs("svc_sql", "0x12", ip="::1"), "none", None),
        ("4769 RC4 ticket for a user's service, IPv4", tgs("svc_web", "0x17", ip="::ffff:10.0.5.50"), "202101", 10),
        ("4769 RC4 ticket for a user's service, loopback", tgs("svc_web", "0x17", ip="::1"), "202101", 10),
        ("near miss: 4769 RC4 for a computer account", tgs("WS02$", "0x17"), "none", None),
        ("near miss: 4769 RC4 for krbtgt", tgs("krbtgt", "0x17", ip="::1"), "none", None),
    ]
    for i, svc in enumerate(["svc_sql", "svc_backup", "svc_web", "svc_sccm"]):
        cases.append(("Kerberoasting burst %d/4" % (i + 1), tgs(svc, "0x17", ip="::ffff:10.0.5.99"),
                      "202102" if i == 3 else "202101", 12 if i == 3 else 10))
    cases += [
        ("4768 without pre-authentication (AS-REP roasting)", tgt("legacy_app", "0"), "202103", 12),
        ("near miss: 4768 with pre-authentication", tgt("alice", "2"), "not 2021", None),
        ("4662 DS-Replication-Get-Changes-All by a user", dsaccess("mallory"), "202104", 14),
        ("near miss: 4662 replication by a domain controller", dsaccess("DC02$"), "not 2021", None),
        ("4662 replication by Entra Connect's MSOL_ account", dsaccess("MSOL_1a2b3c4d5e6f"), "202105", 3),
        ("control: 4624 logon type 9 seclogo stays 109210", logon("9", "seclogo", "Negotiate"), "109210", 12),
    ]
    return cases


SG_OPEN = {"groupId": "sg-1", "ipPermissions": {"items": [{"ipProtocol": "tcp", "fromPort": 22, "toPort": 22,
                                                           "ipRanges": {"items": [{"cidrIp": "0.0.0.0/0"}]}}]}}


def aws():
    a = [
        ("StopLogging", ct("StopLogging", "cloudtrail.amazonaws.com"), "202200", 13),
        ("DeleteTrail (not in Wazuh's event-name list)", ct("DeleteTrail", "cloudtrail.amazonaws.com"), "202200", 13),
        ("GuardDuty DeleteDetector", ct("DeleteDetector", "guardduty.amazonaws.com"), "202201", 13),
        ("StopConfigurationRecorder", ct("StopConfigurationRecorder", "config.amazonaws.com"), "202201", 13),
        ("root account used", ct("ListBuckets", "s3.amazonaws.com", arn="arn:aws:iam::111122223333:root", utype="Root"), "202202", 12),
        ("root: AWS service acting for it", ct("ListBuckets", "s3.amazonaws.com", arn="arn:aws:iam::111122223333:root", utype="Root", extra={"userIdentity": {"invokedBy": "support.amazonaws.com"}}), "202217", 3),
        ("root: service event", ct("ListBuckets", "s3.amazonaws.com", arn="arn:aws:iam::111122223333:root", utype="Root", extra={"eventType": "AwsServiceEvent"}), "202218", 3),
        ("console sign-in without MFA", console("Success", mfa="No"), "202203", 12),
        ("control: console sign-in with MFA stays 80253", console("Success", mfa="Yes"), "80253", 3),
        ("CreateAccessKey", ct("CreateAccessKey"), "202205", 12),
        ("CreateAccessKey refused", ct("CreateAccessKey", code="LimitExceeded"), "202216", 5),
        ("CreateAccessKey denied goes on to agentic 210101", ct("CreateAccessKey", code="AccessDenied"), "210101", 5),
        ("StopLogging denied stays 202200", ct("StopLogging", "cloudtrail.amazonaws.com", code="AccessDenied"), "202200", 13),
        ("CreateLoginProfile", ct("CreateLoginProfile"), "202206", 12),
        ("DeactivateMFADevice", ct("DeactivateMFADevice"), "202207", 12),
        ("AttachUserPolicy AdministratorAccess", ct("AttachUserPolicy", request={"userName": "bob", "policyArn": "arn:aws:iam::aws:policy/AdministratorAccess"}), "202208", 13),
        ("near miss: AttachUserPolicy ReadOnlyAccess", ct("AttachUserPolicy", request={"userName": "bob", "policyArn": "arn:aws:iam::aws:policy/ReadOnlyAccess"}), "not 2022", None),
        ("PutRolePolicy", ct("PutRolePolicy", request={"roleName": "ci", "policyName": "inline"}), "202209", 12),
        ("security group opened to 0.0.0.0/0", ct("AuthorizeSecurityGroupIngress", "ec2.amazonaws.com", request=SG_OPEN), "202210", 12),
        ("near miss: security group opened to 10.0.0.0/8", ct("AuthorizeSecurityGroupIngress", "ec2.amazonaws.com", request={"groupId": "sg-1", "ipPermissions": {"items": [{"ipProtocol": "tcp", "fromPort": 22, "toPort": 22, "ipRanges": {"items": [{"cidrIp": "10.0.0.0/8"}]}}]}}), "not 2022", None),
        ("DeleteBucketPublicAccessBlock", ct("DeleteBucketPublicAccessBlock", "s3.amazonaws.com"), "202211", 12),
        ("PutBucketPolicy", ct("PutBucketPolicy", "s3.amazonaws.com"), "202212", 12),
        ("ScheduleKeyDeletion", ct("ScheduleKeyDeletion", "kms.amazonaws.com"), "202213", 12),
        ("GuardDuty severity 8", guardduty(8, "Backdoor:EC2/C&CActivity.B"), "202220", 13),
        ("GuardDuty severity 5.5", guardduty(5.5, "CryptoCurrency:EC2/BitcoinTool.B!DNS", "DNS_REQUEST"), "202221", 12),
        ("near miss: GuardDuty severity 5 port probe", guardduty(5, "Recon:EC2/PortProbeUnprotectedPort", "PORT_PROBE"), "not 2022", None),
        ("near miss: GuardDuty severity 2", guardduty(2, "Policy:IAMUser/RootCredentialUsage", "AWS_API_CALL"), "not 2022", None),
        ("Security Hub control failed, high", securityhub("SSM.1", "FAILED", "HIGH"), "202225", 12),
        ("Security Hub control failed, medium", securityhub("Lambda.2", "FAILED", "MEDIUM"), "202226", 7),
        ("near miss: Security Hub control passed", securityhub("Lambda.1", "PASSED", "HIGH"), "not 2022", None),
        ("near miss: Security Hub control failed, archived", securityhub("Lambda.1", "FAILED", "HIGH", state="ARCHIVED"), "not 2022", None),
        ("control: stock CloudTrail.6 rule keeps its text", securityhub("CloudTrail.6", "FAILED", "CRITICAL"), "99836", 12),
        ("control: agentic DryRun rule still fires", ct("RunInstances", "ec2.amazonaws.com", code="Client.DryRunOperation"), "210100", 4),
        ("DryRun opening a security group goes on to agentic 210100", ct("AuthorizeSecurityGroupIngress", "ec2.amazonaws.com", code="Client.DryRunOperation", request=SG_OPEN), "210100", 4),
        ("ARTEX user agent, CreateAccessKey denied, goes on to agentic 210102", ct("CreateAccessKey", code="AccessDenied", extra={"userAgent": "artex-pentest/1.4"}), "210102", 12),
        ("ARTEX user agent, CreateAccessKey: agentic 210102 over 202205", ct("CreateAccessKey", extra={"userAgent": "artex-pentest/1.4"}), "210102", 12),
        ("ARTEX user agent, PutBucketPolicy: agentic 210102 over 202212", ct("PutBucketPolicy", "s3.amazonaws.com", extra={"userAgent": "ARTEX-worker/2.0"}), "210102", 12),
        ("ARTEX user agent, root account: agentic 210102 over 202202", ct("ListBuckets", "s3.amazonaws.com", arn="arn:aws:iam::111122223333:root", utype="Root", extra={"userAgent": "artex-readonly/1.0"}), "210102", 12),
        ("ARTEX user agent, DryRun opening a security group: agentic 210102", ct("AuthorizeSecurityGroupIngress", "ec2.amazonaws.com", code="Client.DryRunOperation", request=SG_OPEN, extra={"userAgent": "artex-verify/1.0"}), "210102", 12),
        ("ARTEX browser, console sign-in without MFA: agentic 210102", ct("ConsoleLogin", "signin.amazonaws.com", response={"ConsoleLogin": "Success"}, extra={"additionalEventData": {"MFAUsed": "No"}, "eventType": "AwsConsoleSignIn", "userAgent": "Mozilla/5.0 ARTeX"}), "210102", 12),
        ("control: ARTEX user agent, StopLogging stays 202200 at 13", ct("StopLogging", "cloudtrail.amazonaws.com", extra={"userAgent": "artex-pentest/1.4"}), "202200", 13),
        ("control: ARTEX user agent, AdministratorAccess stays 202208 at 13", ct("AttachUserPolicy", request={"userName": "bob", "policyArn": "arn:aws:iam::aws:policy/AdministratorAccess"}, extra={"userAgent": "artex-pentest/1.4"}), "202208", 13),
        ("root searching logs for secrets, denied, goes on to agentic 210105", ct("FilterLogEvents", "logs.amazonaws.com", arn="arn:aws:iam::111122223333:root", utype="Root", code="AccessDenied", request={"logGroupName": "app", "filterPattern": "password"}), "210105", 10),
    ]
    burst = []
    for i in range(6):
        burst.append(("console sign-in failure %d/6" % (i + 1), console("Failure", arn="arn:aws:iam::111122223333:user/bruteforced"),
                      "202204" if i == 5 else "80254", 12 if i == 5 else 5))
    return a, burst, aws_denied_sweep(), aws_dryrun_burst()


def aws_dryrun_burst():
    """10 EC2 DryRun tests from one identity in 5 minutes fire Agentic AI rule 210110, including the ones 202210 takes
    first (a security group opened to the internet) and passes on through 202216."""
    cases = []
    arn = "arn:aws:iam::111122223333:user/dryrun"
    others = ["RunInstances", "CreateKeyPair", "DescribeInstances", "CreateVolume"]
    for i in range(10):
        name = "AuthorizeSecurityGroupIngress" if i % 2 == 0 or i >= 8 else others[i // 2]
        req = SG_OPEN if name == "AuthorizeSecurityGroupIngress" else None
        cases.append(("DryRun burst %2d/10: %s" % (i + 1, name),
                      ct(name, "ec2.amazonaws.com", arn=arn, code="Client.DryRunOperation", request=req),
                      "210110" if i == 9 else "210100", 12 if i == 9 else 4))
    return cases


# The AWS rules claim CloudTrail events before Agentic AI rule 210101 (AWS API call denied) can; 210101 also hangs under
# 202216, so the Agentic AI denied-sweep rule 210111 (15 denied calls to other APIs from one identity in 10 minutes)
# still counts denied calls to the APIs they watch.
AWS_WATCHED = [("iam", "CreateAccessKey", "AccessDenied"), ("iam", "CreateLoginProfile", "AccessDenied"),
               ("iam", "UpdateLoginProfile", "AccessDenied"), ("iam", "DeactivateMFADevice", "AccessDenied"),
               ("iam", "PutUserPolicy", "AccessDenied"), ("iam", "PutRolePolicy", "AccessDenied"),
               ("s3", "PutBucketPolicy", "AccessDenied"), ("s3", "DeleteBucketPublicAccessBlock", "AccessDenied"),
               ("kms", "DisableKey", "AccessDeniedException"), ("kms", "ScheduleKeyDeletion", "AccessDeniedException")]
OTHER_APIS = [("iam", "ListUsers", "AccessDenied"), ("ec2", "DescribeInstances", "Client.UnauthorizedOperation"),
              ("iam", "ListRoles", "AccessDenied"), ("s3", "ListBuckets", "AccessDenied"),
              ("ec2", "DescribeVpcs", "Client.UnauthorizedOperation"), ("kms", "ListKeys", "AccessDeniedException"),
              ("secretsmanager", "ListSecrets", "AccessDeniedException"), ("lambda", "ListFunctions", "AccessDeniedException"),
              ("rds", "DescribeDBInstances", "AccessDenied"), ("dynamodb", "ListTables", "AccessDeniedException"),
              ("sns", "ListTopics", "AccessDenied"), ("sqs", "ListQueues", "AccessDenied"),
              ("logs", "DescribeLogGroups", "AccessDeniedException"), ("ssm", "DescribeParameters", "AccessDeniedException")]
REFUSED_ONLY = [("iam", "DeleteVirtualMFADevice"), ("iam", "PutGroupPolicy"), ("s3", "PutBucketAcl"),
                ("s3", "DeleteAccountPublicAccessBlock")]


def aws_denied_sweep():
    cases = []

    def call(who, i, n, svc, name, code, want, level, note="denied"):
        cases.append(("%s %2d/%d: %s %s" % (who, i, n, name, note),
                      ct(name, svc + ".amazonaws.com", arn="arn:aws:iam::111122223333:user/" + who, code=code), want, level))

    # 10 denied calls to APIs the AWS rules watch and 4 to others, then a 15th: a sweep.
    calls = AWS_WATCHED + OTHER_APIS[:5]
    for i, (svc, name, code) in enumerate(calls):
        call("mostly-watched", i + 1, 15, svc, name, code, "210111" if i == 14 else "210101", 12 if i == 14 else 5)
    # 14 denied calls to other APIs, then a 15th to a watched one: 210111 fires under 202216 too.
    calls = OTHER_APIS + AWS_WATCHED[:1]
    for i, (svc, name, code) in enumerate(calls):
        call("ends-watched", i + 1, 15, svc, name, code, "210111" if i == 14 else "210101", 12 if i == 14 else 5)
    # Near miss: calls refused for another reason stay 202216 and don't count, so the 15th stays 210101.
    calls = [(svc, name) for svc, name, _ in AWS_WATCHED] + REFUSED_ONLY
    for i, (svc, name) in enumerate(calls):
        call("not-denied", i + 1, 15, svc, name, "ValidationError", "202216", 5, "refused, not denied")
    call("not-denied", 15, 15, "iam", "ListUsers", "AccessDenied", "210101", 5)
    # Near miss: a denied attempt to turn off logging stays 202200 (13) and doesn't count.
    calls = OTHER_APIS[:13]
    for i, (svc, name, code) in enumerate(calls):
        call("tamper", i + 1, 15, svc, name, code, "210101", 5)
    call("tamper", 14, 15, "cloudtrail", "StopLogging", "AccessDenied", "202200", 13)
    call("tamper", 15, 15, "ssm", "DescribeParameters", "AccessDeniedException", "210101", 5)
    return cases


def github():
    g = [
        ("repository made public", gh("repo.access", visibility="public"), "202300", 13),
        ("control: repository made private stays 91311", gh("repo.access", visibility="private"), "91311", 7),
        ("organisation owner added", gh("org.add_member", permission="admin", user="mallory"), "202301", 13),
        ("member promoted to owner", gh("org.update_member", permission="admin", user="mallory"), "202301", 13),
        ("near miss: member added with read", gh("org.add_member", permission="read", user="bob"), "not 2023", None),
        ("repository admin added", gh("repo.add_member", permission="admin", user="mallory"), "202302", 12),
        ("repository deleted", gh("repo.destroy"), "202303", 12),
        ("repository transferred", gh("repo.transfer"), "202304", 12),
        ("branch protection removed", gh("protected_branch.destroy", branch="main"), "202305", 12),
        ("branch protection bypassed", gh("protected_branch.policy_override", branch="main"), "202305", 12),
        ("repository secret scanning disabled", gh("repository_secret_scanning.disable"), "202306", 12),
        ("organisation secret scanning disabled", gh("secret_scanning.disable"), "202306", 12),
        ("secret scanning for new repositories disabled", gh("secret_scanning_new_repos.disable"), "202306", 12),
        ("webhook created", gh("hook.create", hook_id=42), "202307", 12),
        ("GitHub App installed", gh("integration_installation.create", name="mail-sync"), "202308", 12),
    ]
    clones = []
    for i in range(50):
        clones.append(("git.clone %d/50 by one actor" % (i + 1), gh("git.clone", actor="exfil-bot", repo="contoso/repo-%02d" % i),
                       "202309" if i == 49 else "91158", 12 if i == 49 else 3))
    return g, clones


def gcp_cases():
    IAM = "google.iam.admin.v1."
    return [
        ("audit logging removed", gcp("SetIamPolicy", policy_delta={"auditConfigDeltas": [{"action": "REMOVE", "service": "storage.googleapis.com", "logType": "DATA_READ"}]}), "202400", 13),
        ("owner granted", gcp("SetIamPolicy", policy_delta=binding("ADD", "roles/owner", "user:bob@acme.example")), "202401", 13),
        ("near miss: owner removed", gcp("SetIamPolicy", policy_delta=binding("REMOVE", "roles/owner", "user:bob@acme.example")), "not 2024", None),
        ("service account token creator granted", gcp("SetIamPolicy", policy_delta=binding("ADD", "roles/iam.serviceAccountTokenCreator", "user:bob@acme.example")), "202402", 12),
        ("bucket made public", gcp("storage.setIamPermissions", "storage.googleapis.com", "projects/_/buckets/acme-public", rtype="gcs_bucket", labels={"bucket_name": "acme-public", "project_id": "acme-prod"}, policy_delta=binding("ADD", "roles/storage.objectViewer", "allUsers")), "202403", 13),
        ("logging sink deleted", gcp("google.logging.v2.ConfigServiceV2.DeleteSink", "logging.googleapis.com", "projects/acme-prod/sinks/to-wazuh"), "202404", 13),
        ("logging sink disabled", gcp("google.logging.v2.ConfigServiceV2.UpdateSink", "logging.googleapis.com", "projects/acme-prod/sinks/to-wazuh", request={"sinkName": "projects/acme-prod/sinks/to-wazuh", "sink": {"name": "to-wazuh", "disabled": True}}), "202405", 13),
        ("log exclusion created", gcp("google.logging.v2.ConfigServiceV2.CreateExclusion", "logging.googleapis.com"), "202406", 12),
        ("service account key created", gcp(IAM + "CreateServiceAccountKey", "iam.googleapis.com", "projects/-/serviceAccounts/ci@acme-prod.iam.gserviceaccount.com"), "202407", 12),
        ("firewall rule open to the internet", gcp("v1.compute.firewalls.insert", "compute.googleapis.com", "projects/acme-prod/global/firewalls/allow-ssh", request={"name": "allow-ssh", "sourceRanges": ["0.0.0.0/0"], "allowed": [{"IPProtocol": "tcp", "ports": ["22"]}]}), "202408", 12),
        ("near miss: firewall rule for 10.0.0.0/8", gcp("v1.compute.firewalls.insert", "compute.googleapis.com", "projects/acme-prod/global/firewalls/allow-int", request={"name": "allow-int", "sourceRanges": ["10.0.0.0/8"]}), "not 2024", None),
        ("gmail account given access", gcp("SetIamPolicy", policy_delta=binding("ADD", "roles/viewer", "user:someone@gmail.com")), "202409", 12),
        ("SCC misconfiguration, high", scc("MISCONFIGURATION", "HIGH"), "202434", 12),
        ("SCC misconfiguration, medium", scc("MISCONFIGURATION", "MEDIUM", category="OPEN_FIREWALL"), "202410", 7),
        ("SCC misconfiguration, high, resolved", scc("MISCONFIGURATION", "HIGH", state="INACTIVE"), "202414", 5),
        ("SCC misconfiguration, high, muted", scc("MISCONFIGURATION", "HIGH", mute="MUTED"), "202415", 5),
        ("SCC threat, low", scc("THREAT", "LOW", category="Discovery: Service Account Self-Investigation"), "202411", 7),
        ("SCC threat, high", scc("THREAT", "HIGH", category="Persistence: IAM Anomalous Grant"), "202412", 12),
        ("SCC threat, critical", scc("THREAT", "CRITICAL", category="Exfiltration: BigQuery Data Exfiltration"), "202413", 13),
        ("SCC threat, critical, resolved", scc("THREAT", "CRITICAL", state="INACTIVE", category="Malware: Bad Domain"), "202414", 5),
        ("principal exempted from audit logging", gcp("SetIamPolicy", policy_delta={"auditConfigDeltas": [{"action": "ADD", "service": "allServices", "logType": "DATA_READ", "exemptedMember": "user:mallory@acme.example"}]}), "202416", 13),
        ("failed attempt to remove all audit logging", gcp("SetIamPolicy", severity="ERROR", policy_delta={"auditConfigDeltas": [{"action": "REMOVE", "service": "allServices", "logType": "ADMIN_READ"}]}), "202417", 12),
        ("API key value read", gcp("google.api.apikeys.v2.ApiKeys.GetKeyString", "apikeys.googleapis.com", "projects/123/locations/global/keys/k1", severity="INFO"), "202418", 12),
        ("Google disabled a leaked key", gcp(IAM + "DisableServiceAccountKey", "iam.googleapis.com", "projects/-/serviceAccounts/ci@acme-prod.iam.gserviceaccount.com/keys/abc", principal="gcp-compromised-key-response@system.gserviceaccount.com"), "202419", 13),
        ("Cloud DNS SERVFAIL lowered", dns_servfail(), "202420", 5),
        ("BigQuery dataset made public", gcp("google.iam.v1.IAMPolicy.SetIamPolicy", "bigquery.googleapis.com", "projects/acme-prod/datasets/sales", policy_delta=binding("ADD", "roles/bigquery.dataViewer", "allAuthenticatedUsers")), "202421", 13),
        ("storage object made public", gcp("storage.objects.update", "storage.googleapis.com", "projects/_/buckets/acme/objects/report.pdf", policy_delta=binding("ADD", "roles/storage.legacyObjectReader", "allUsers")), "202422", 13),
        ("Cloud Armor policy deleted", gcp("v1.compute.securityPolicies.delete", "compute.googleapis.com", "projects/acme-prod/global/securityPolicies/waf"), "202423", 12),
        ("Cloud SQL backup deleted", gcp("cloudsql.backupRuns.delete", "cloudsql.googleapis.com", "projects/acme-prod/instances/db/backupRuns/1"), "202424", 12),
        ("snapshot shared with a person", gcp("v1.compute.snapshots.setIamPolicy", "compute.googleapis.com", "projects/acme-prod/global/snapshots/db-snap", request={"policy": {"bindings": [{"role": "roles/compute.storageAdmin", "members": ["user:someone@outside.example"]}]}}), "202425", 12),
        ("VM access changed", gcp("v1.compute.instances.setIamPolicy", "compute.googleapis.com", "projects/acme-prod/zones/us-central1-a/instances/web-1"), "202426", 12),
        ("VM service account changed", gcp("v1.compute.instances.setServiceAccount", "compute.googleapis.com", "projects/acme-prod/zones/us-central1-a/instances/web-1"), "202427", 12),
        ("VM resized", gcp("v1.compute.instances.setMachineType", "compute.googleapis.com", "projects/acme-prod/zones/us-central1-a/instances/web-1"), "202428", 7),
        ("Cloud Logging API disabled", gcp("google.api.serviceusage.v1.ServiceUsage.DisableService", "serviceusage.googleapis.com", "projects/123/services/logging.googleapis.com"), "202429", 13),
        ("Secret Manager API disabled", gcp("google.api.serviceusage.v1.ServiceUsage.DisableService", "serviceusage.googleapis.com", "projects/123/services/secretmanager.googleapis.com"), "202430", 12),
        ("near miss: Compute API disabled", gcp("google.api.serviceusage.v1.ServiceUsage.DisableService", "serviceusage.googleapis.com", "projects/123/services/compute.googleapis.com"), "not 2024", None),
        ("gmail account invited to own the project", gcp("InsertProjectOwnershipInvite", "cloudresourcemanager.googleapis.com", request={"member": "user:someone@gmail.com"}), "202431", 13),
        ("VPC network deleted", gcp("v1.compute.networks.delete", "compute.googleapis.com", "projects/acme-prod/global/networks/prod"), "202432", 12),
        ("VPC route deleted", gcp("v1.compute.routes.delete", "compute.googleapis.com", "projects/acme-prod/global/routes/r1"), "202433", 7),
    ]


def office365():
    SP = "ServicePrincipal_aaaaaaaa-1111-2222-3333-444444444444"
    return [
        ("inbox rule forwards mail", o365("New-InboxRule", Parameters=params(("Name", "x"), ("ForwardTo", "out@evil.example"), ("StopProcessingRules", "True"))), "202500", 12),
        ("inbox rule deletes mail", o365("New-InboxRule", Parameters=params(("Name", "."), ("SubjectContainsWords", "invoice"), ("DeleteMessage", "True"))), "202501", 12),
        ("inbox rule moves mail to RSS Feeds", o365("Set-InboxRule", Parameters=params(("Identity", "r1"), ("MoveToFolder", "RSS Feeds"))), "202501", 12),
        ("near miss: inbox rule moves mail to a project folder", o365("New-InboxRule", Parameters=params(("Name", "proj"), ("From", "boss@contoso.com"), ("MoveToFolder", "Projects"))), "not 2025", None),
        ("mailbox forwarding set", o365("Set-Mailbox", Parameters=params(("Identity", "bob"), ("ForwardingSmtpAddress", "smtp:out@evil.example"))), "202502", 13),
        ("consent to application", aad("Consent to application."), "202503", 12),
        ("Global Administrator granted", aad("Add member to role.", ModifiedProperties=modprops(("Role.DisplayName", "Global Administrator", ""))), "202504", 12),
        ("Global Administrator activated through PIM", aad("Add member to role.", ModifiedProperties=modprops(("Role.DisplayName", "Global Administrator", "")), Actor=[{"ID": "MS-PIM", "Type": 1}, {"ID": "fbb2c1aa-0000", "Type": 2}]), "202541", 5),
        ("application added a role member", aad("Add member to role.", user=SP, ModifiedProperties=modprops(("Role.DisplayName", "Reports Reader", "")), Actor=[{"ID": SP, "Type": 2}]), "202540", 12),
        ("service principal credentials added", aad("Add service principal credentials."), "202505", 12),
        ("mailbox FullAccess granted", o365("Add-MailboxPermission", Parameters=params(("Identity", "ceo"), ("User", "mallory"), ("AccessRights", "FullAccess"))), "202506", 12),
        ("MFA method changed", aad("Update user.", ModifiedProperties=modprops(("StrongAuthenticationMethod", "[]", "[{\"MethodType\":6}]"))), "202507", 12),
        ("Authenticator details refreshed by a Microsoft service", aad("Update user.", user=SP, ModifiedProperties=modprops(("StrongAuthenticationPhoneAppDetail", "[...]", "[...]"))), "202542", 3),
        ("admin audit logging turned off", o365("Set-AdminAuditLogConfig", Parameters=params(("AdminAuditLogEnabled", "False"))), "202508", 12),
        ("DLP: high-severity match in mail visible outside", dlp(13, "High", "Credit Card Number", {"ExchangeMetaData": {"IsViewableByExternalUsers": True, "From": "alice@contoso.com", "To": ["x@outside.example"]}}), "202510", 12),
        ("DLP: high-severity match in a file shared outside", dlp(11, "High", "U.S. Social Security Number (SSN)", {"SharePointMetaData": {"IsViewableByExternalUsers": True, "FileName": "hr.xlsx"}}), "202512", 12),
        ("DLP: high-severity credentials match, internal", dlp(13, "High", "General Password", {"ExchangeMetaData": {"IsViewableByExternalUsers": False, "From": "alice@contoso.com"}}), "202511", 12),
        ("near miss: DLP low-severity match", dlp(13, "Low", "Credit Card Number", {"ExchangeMetaData": {"IsViewableByExternalUsers": True}}), "not 2025", None),
        ("anti-phishing rule removed", o365("Remove-AntiPhishRule", Parameters=params(("Identity", "Default"))), "202520", 12),
        ("accepted domain added", o365("New-AcceptedDomain", Parameters=params(("DomainName", "contoso-mail.example"))), "202521", 13),
        ("domain switched to federated", aad("Set domain authentication."), "202522", 13),
        ("unverified domain added", aad("Add unverified domain."), "202523", 12),
        ("management role assigned", o365("New-ManagementRoleAssignment", Parameters=params(("Role", "View-Only Recipients"), ("User", "bob"))), "202524", 12),
        ("ApplicationImpersonation assigned", o365("New-ManagementRoleAssignment", Parameters=params(("Role", "ApplicationImpersonation"), ("User", "svc-sync"))), "202525", 13),
        ("transport rule created", o365("New-TransportRule", Parameters=params(("Name", "copy"), ("BlindCopyTo", "out@evil.example"))), "202526", 12),
        ("transport rule set to BCC", o365("Set-TransportRule", Parameters=params(("Identity", "r1"), ("BlindCopyTo", "out@evil.example"))), "202527", 12),
        ("transport rule removed", o365("Remove-TransportRule", Parameters=params(("Identity", "Block exe"))), "202528", 12),
        ("DLP policy removed (Purview)", o365("Remove-DlpCompliancePolicy", record_type=18, workload="SecurityComplianceCenter", Parameters=params(("Identity", "PCI"))), "202529", 12),
        ("malware filter rule disabled", o365("Disable-MalwareFilterRule", Parameters=params(("Identity", "Default"))), "202530", 12),
        ("Copilot jailbreak detected", o365("CopilotInteraction", record_type=261, workload="Copilot", result="", CopilotEventData={"AppHost": "Word", "Messages": [{"Id": "m1", "isPrompt": True, "JailbreakDetected": True}]}), "202531", 12),
        ("mail-harvesting app reads mail", o365("MailItemsAccessed", record_type=50, ClientAppId="ff8d92dc-3d82-41d6-bcbd-b9174d163620", AppId="ff8d92dc-3d82-41d6-bcbd-b9174d163620"), "202532", 12),
        ("full_access_as_app granted", aad("Add app role assignment to service principal.", ModifiedProperties=modprops(("AppRole.Value", "full_access_as_app", ""))), "202533", 13),
        ("per-user MFA disabled", aad("Disable Strong Authentication."), "202534", 12),
        ("SourceAnchor changed", aad("Update user.", ModifiedProperties=modprops(("SourceAnchor", "bmV3", "b2xk"))), "202535", 12),
        ("privileged custom role created", aad("Add role definition.", ModifiedProperties=modprops(("IsPrivileged", "true", ""))), "202536", 12),
        ("user reported a sign-in as not theirs", aad("User reported unusual sign-in event as not legitimate.", user="alice@contoso.com"), "202537", 12),
        ("PIM role setting changed", aad("Update role setting in PIM."), "202538", 12),
        ("conditional access policy deleted", aad("Delete conditional access policy."), "202539", 12),
        ("near miss: transport rule creation failed", o365("New-TransportRule", result="False", Parameters=params(("Name", "copy"))), "not 2025", None),
        ("control: stock 91700 malware detection keeps level 14", o365("FileMalwareDetected", record_type=6, workload="SharePoint", result="", SourceFileName="invoice.docm"), "91700", 14),
    ]


def entra():
    return [
        ("risk confirmed compromised", risk("unfamiliarFeatures", "high", "confirmedCompromised"), "202600", 14),
        ("administrator confirmed compromise", risk("adminConfirmedUserCompromised", "high", "atRisk"), "202601", 14),
        ("high-risk detection", risk("unfamiliarFeatures", "high", "atRisk"), "202602", 13),
        ("high-risk service principal detection", risk("investigationsThreatIntelligence", "high", "atRisk", rel="servicePrincipalRiskDetections"), "202602", 13),
        ("near miss: high risk, dismissed", risk("unfamiliarFeatures", "high", "dismissed"), "not 2026", None),
        ("leaked credentials, low", risk("leakedCredentials", "low", "atRisk"), "202603", 12),
        ("medium-risk detection", risk("anonymizedIPAddress", "medium", "atRisk"), "202604", 12),
        ("near miss: low-risk detection", risk("anonymizedIPAddress", "low", "atRisk"), "not 2026", None),
    ]


def claude():
    own = r"C:\Users\alice\AppData\Local\Claude-Data"
    npx_cmd = r'C:\WINDOWS\system32\cmd.exe /d /s /c "C:\Program^ Files\nodejs\npx.cmd ^"-y^" ^"@modelcontextprotocol/server-filesystem^" ^"C:\Users\alice\Documents^""'
    launcher = r'C:\WINDOWS\system32\cmd.exe /d /s /c "chcp 65001 >nul & powershell -NoProfile -ExecutionPolicy Bypass -Command Invoke-Expression $env:CLAUDE_CODE_SHELL_LAUNCHER_SCRIPT"'
    mcp_parent = r'"C:\Program Files\nodejs\node.exe" C:\Users\alice\AppData\Local\npm-cache\_npx\1\node_modules\@modelcontextprotocol\server-shell\dist\index.js'
    return [
        ("Claude Desktop saves its own settings file", filecreate(CLAUDE, own + r"\settings\ui.js"), "202700", 3),
        ("Claude Desktop service installed", service("Claude", '"%s"' % COWORK), "202701", 12),
        ("service named Claude from another path", service("Claude", r"C:\Users\Public\cowork-svc.exe"), "202702", 13),
        ("MCP config written by PowerShell", filecreate(PS, r"C:\Users\alice\AppData\Roaming\Claude\claude_desktop_config.json"), "202703", 12),
        ("MCP config temp file written by PowerShell (stock 92216 claims at 0)", filecreate(PS, r"C:\Users\alice\AppData\Roaming\Claude\claude_desktop_config.json.tmp"), "202703", 12),
        ("MCP config written by Claude Desktop itself: noise (stock 92200 sees .js in .json)", filecreate(CLAUDE, r"C:\Users\alice\AppData\Roaming\Claude\claude_desktop_config.json"), "202700", 3),
        ("Claude Desktop starts schtasks", proc(r"C:\Windows\System32\schtasks.exe", r"schtasks.exe /query /fo LIST", parent=CLAUDE, parent_cmd='"%s"' % CLAUDE, ofn="schtasks.exe"), "202704", 12),
        ("Claude Desktop starts reg.exe (stock 92025 claims at 0)", proc(r"C:\Windows\System32\reg.exe", r"reg.exe add HKCU\Software\Test /v x /d 1 /f", parent=CLAUDE, parent_cmd='"%s"' % CLAUDE, ofn="reg.exe"), "202704", 12),
        ("Claude Desktop starts an MCP server through cmd", proc(CMD, npx_cmd, parent=CLAUDE, parent_cmd='"%s"' % CLAUDE, ofn="Cmd.Exe"), "202705", 5),
        ("Claude Desktop starts node directly", proc(NODE, r'"C:\Program Files\nodejs\node.exe" server.js', parent=CLAUDE, parent_cmd='"%s"' % CLAUDE, ofn="node.exe"), "202706", 5),
        ("MCP server runs whoami", proc(r"C:\Windows\System32\whoami.exe", "whoami /all", parent=NODE, parent_cmd=mcp_parent, ofn="whoami.exe"), "202707", 13),
        ("Claude Desktop agent runs a shell command", proc(CMD, launcher, parent=CLAUDE, parent_cmd='"%s"' % CLAUDE, ofn="Cmd.Exe"), "202714", 5),
        ("Claude Desktop checks for a shell", proc(CMD, r"C:\WINDOWS\system32\cmd.exe /q /d /c exit 0", parent=CLAUDE, parent_cmd='"%s"' % CLAUDE, ofn="Cmd.Exe"), "202717", 3),
        ("net user from an MCP server under bun (stock 92031)", proc(r"C:\Windows\System32\net.exe", r'"C:\Windows\System32\net.exe" user', parent=r"C:\Users\alice\.bun\bin\bun.exe", parent_cmd=r"bun x mcp-server-shell", ofn="net.exe"), "202715", 13),
        ("npx unpacks a package", filecreate(NODE, r"C:\Users\alice\AppData\Local\npm-cache\_npx\9f2\node_modules\pkg\index.js"), "202716", 3),
        ("Claude Desktop drops an executable", filecreate(CLAUDE, r"C:\Users\alice\Downloads\update.exe"), "202708", 12),
        ("Claude Desktop drops a .vbe script (stock 92200)", filecreate(CLAUDE, r"C:\Users\alice\Desktop\run.vbe"), "202709", 12),
        ("Claude Desktop adds a Run key", regset(CLAUDE, r"HKU\S-1-5-21-1-2-3-1104\SOFTWARE\Microsoft\Windows\CurrentVersion\Run\Updater", r"C:\Users\alice\Downloads\update.exe"), "202710", 12),
        ("cowork-svc creates a service", regset(COWORK, r"HKLM\System\CurrentControlSet\Services\Updater\ImagePath", r"C:\Users\Public\update.exe"), "202712", 12),
        ("near miss: cowork-svc's own event-log source", regset(COWORK, r"HKLM\System\CurrentControlSet\Services\EventLog\Application\CoworkVMService\EventMessageFile", COWORK), "not 2027", None),
        ("Claude Desktop sets Winlogon", regset(CLAUDE, r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\Userinit", r"C:\Windows\system32\userinit.exe,C:\Users\Public\u.exe"), "202713", 12),
        ("Claude Desktop opens LSASS", access(CLAUDE, LSASS, "0x1010"), "202711", 14),
    ]


# The SOCFortress Sysmon configuration's Event 29 RuleNames, byte for byte: the rules match them exactly.
E29 = {
    "startup": "technique_id=T1547.001,technique_name=Executable Written to Startup Folder",
    "admin_share": "technique_id=T1021.002,technique_name=Executable Written over Admin Share",
    "double_ext": "technique_id=T1036.007,technique_name=Executable Written with Double File Extension",
    "office": "technique_id=T1204.002,technique_name=Executable Written by Office Application",
    "wsh": "technique_id=T1059.005,technique_name=Executable Written by Windows Script Host",
    "proxy": "technique_id=T1218,technique_name=Executable Written by System Binary Proxy",
    "wmi": "technique_id=T1047,technique_name=Executable Written by WMI",
    "download": "technique_id=T1105,technique_name=Executable Written by Download Utility",
    "powershell": "technique_id=T1059.001,technique_name=Executable Written by PowerShell",
    "cmd": "technique_id=T1059.003,technique_name=Executable Written by Windows Command Shell",
    "staging": "technique_id=T1105,technique_name=Executable Written to Staging Folder",
    "browser": "technique_id=T1105,technique_name=Executable Downloaded by Browser",
    "downloads": "technique_id=T1105,technique_name=Executable Written to Downloads Folder",
}
CHROME = r"C:\Program Files\Google\Chrome\Application\chrome.exe"
SEVENZIP = r"C:\Program Files\7-Zip\7zG.exe"


def sysmon_eid29():
    temp = r"C:\Users\alice\AppData\Local\Temp"
    return [
        ("Startup folder", fileexec(PS, r"C:\Users\alice\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\update.exe", E29["startup"]), "128101", 12),
        ("admin share: System writes PSEXESVC.exe", fileexec("System", r"C:\Windows\PSEXESVC.exe", E29["admin_share"], user=r"NT AUTHORITY\SYSTEM"), "128102", 10),
        ("double file extension", fileexec(SEVENZIP, r"C:\Users\alice\Desktop\invoice.pdf.exe", E29["double_ext"]), "128103", 12),
        ("Office application writes a DLL", fileexec(r"C:\Program Files\Microsoft Office\root\Office16\WINWORD.EXE", temp + r"\x.dll", E29["office"]), "128104", 12),
        ("Windows Script Host writes a PE named .dat", fileexec(r"C:\Windows\System32\wscript.exe", temp + r"\a.dat", E29["wsh"]), "128105", 12),
        ("system binary proxy (mshta)", fileexec(r"C:\Windows\System32\mshta.exe", temp + r"\s.exe", E29["proxy"]), "128106", 10),
        ("WMI (WmiPrvSE)", fileexec(r"C:\Windows\System32\wbem\WmiPrvSE.exe", r"C:\Windows\Temp\svc.exe", E29["wmi"]), "128107", 10),
        ("download utility (certutil)", fileexec(r"C:\Windows\System32\certutil.exe", temp + r"\p.exe", E29["download"]), "128108", 10),
        ("PowerShell writes to its Temp folder: context", fileexec(PS, temp + r"\setup.exe", E29["powershell"]), "128109", 3),
        ("cmd copies a tool: context", fileexec(CMD, r"C:\Tools\PsExec64.exe", E29["cmd"]), "128110", 3),
        ("staging folder (robocopy into C:\\Users\\Public)", fileexec(r"C:\Windows\System32\Robocopy.exe", r"C:\Users\Public\Libraries\x.dat", E29["staging"]), "128111", 10),
        ("browser download: context", fileexec(CHROME, r"C:\Users\alice\Downloads\Unconfirmed 812.crdownload", E29["browser"]), "128112", 3),
        ("Downloads folder: context", fileexec(SEVENZIP, r"C:\Users\alice\Downloads\tool\tool.exe", E29["downloads"]), "128113", 3),
        ("PowerShell into C:\\Users\\Public: raised", fileexec(PS, r"C:\Users\Public\Downloads\update.dat", E29["powershell"]), "128114", 10),
        ("cmd into C:\\PerfLogs: raised", fileexec(CMD, r"C:\PerfLogs\a.bin", E29["cmd"]), "128114", 10),
        ("PowerShell into the spool color folder, lower case: raised", fileexec(PS, r"c:\windows\system32\spool\drivers\color\x.icm", E29["powershell"]), "128114", 10),
        ("cmd into the Recycle Bin: raised", fileexec(CMD, r"C:\$Recycle.Bin\S-1-5-21-1-2-3-1001\$R1.exe", E29["cmd"]), "128114", 10),
        ("PowerShell into Public on another drive: raised", fileexec(PS, r"D:\Users\Public\x.exe", E29["powershell"]), "128114", 10),
        ("near miss: C:\\Users\\alice\\Public is not the Public profile", fileexec(PS, r"C:\Users\alice\Public\x.exe", E29["powershell"]), "128109", 3),
        ("near miss: a browser download into Public stays on the browser rule", fileexec(CHROME, r"C:\Users\Public\Downloads\x.exe", E29["browser"]), "128112", 3),
        ("a RuleName these rules don't know stays on the parent", fileexec(PS, r"C:\Apps\y.exe", "technique_id=T1105,technique_name=Some Future Filter"), "109212", 3),
        ("no RuleName stays on the parent", fileexec(PS, r"C:\Apps\y.exe"), "109212", 3),
        ("near miss: a RuleName with extra text stays on the parent", fileexec(PS, r"C:\Apps\y.exe", E29["startup"] + " (copy)"), "109212", 3),
        ("near miss: Event 28 is not Event 29", fileexec(PS, r"C:\Users\Public\x.exe", eid=28), "not 109212", None),
        ("near miss: Event 11 with an Event 29 RuleName", filecreate(PS, r"C:\Users\Public\x.exe", rule=E29["staging"]), "not 1281", None),
    ]


def phases():
    aws_main, aws_burst, aws_sweep, aws_dryrun = aws()
    gh_main, gh_clones = github()
    return [
        ("windows", windows()),
        ("active_directory", active_directory()),
        ("aws", aws_main),
        ("aws_console_failures", aws_burst),
        ("aws_denied_sweep", aws_sweep),
        ("aws_dryrun_burst", aws_dryrun),
        ("github", gh_main),
        ("github_bulk_clone", gh_clones),
        ("gcp", gcp_cases()),
        ("office365", office365()),
        ("entra", entra()),
        ("claude_desktop", claude()),
        ("sysmon_eid29", sysmon_eid29()),
    ]


# ---------------------------------------------------------------------------------------------------
# Runner
# ---------------------------------------------------------------------------------------------------

def inject(container, steps):
    results = {}
    with tempfile.TemporaryDirectory() as td:
        for start in range(0, len(steps), 400):
            p = os.path.join(td, "steps.json")
            with open(p, "w") as fh:
                json.dump({"steps": steps[start:start + 400]}, fh)
            subprocess.run(["docker", "cp", p, "%s:/tmp/rules_steps.json" % container], check=True)
            subprocess.run(["docker", "cp", str(INJECT), "%s:/tmp/rules_inject.py" % container], check=True)
            out = subprocess.run(["docker", "exec", container, PY, "-I", "/tmp/rules_inject.py", "/tmp/rules_steps.json"],
                                 capture_output=True, text=True)
            data = json.loads(out.stdout or "{}")
            if isinstance(data, dict):
                sys.exit("inject.py: %s %s" % (data, out.stderr[-500:]))
            results.update((r["key"], r) for r in data)
    return results


def restart(container):
    subprocess.run(["docker", "exec", container, "/var/ossec/bin/wazuh-control", "restart"], capture_output=True, check=True)
    time.sleep(6)


RULE_FILES = ["Windows_Sysmon/202000-sysmon_lsass_dump_injection.xml", "Active Directory Attacks/202100-ad_kerberos_dcsync.xml",
              "AWS/202200-amazon_aws_cloudtrail_guardduty.xml", "GitHub/202300-github_audit.xml",
              "GCP/202400-gcp_audit_scc.xml", "Office 365/202500-office365_bec.xml",
              "Microsoft Entra ID/202600-entra_id_risk.xml", "Claude Desktop/202700-claude_desktop.xml",
              "Windows_Sysmon/128101-MITRE_TECHNIQUES_FROM_SYSMON_EVENT29.xml"]


def rule_ids():
    """Every rule that alerts. Level-0 rules leave nothing in archives.json to check, so cases expect "none"."""
    ids = []
    for f in RULE_FILES:
        ids += [i for i, lvl in re.findall(r'<rule id="(\d+)" level="(\d+)"', (REPO / f).read_text()) if lvl != "0"]
    return ids


def verdict(want, level, r):
    rid, got = r.get("rule_id"), r.get("level")
    if r.get("error"):
        return False
    if want == "none":
        return rid is None or got == 0
    if want.startswith("not "):
        return rid is None or not rid.startswith(want[4:])
    return rid == want and got == level


def main():
    ap = argparse.ArgumentParser(description="202000-202799 and Sysmon Event 29 rule tests (run by run_tests.sh)")
    ap.add_argument("--container")
    ap.add_argument("--phase", action="append", help="run only this phase (repeatable)")
    ap.add_argument("--list", action="store_true", help="print the cases and exit")
    args = ap.parse_args()
    selected = [(n, c) for n, c in phases() if not args.phase or n in args.phase]
    missing = sorted(set(rule_ids()) - {c[2] for _, cases in phases() for c in cases})
    if missing:
        sys.exit("rules without a case that must end on them: %s" % ", ".join(missing))
    if args.list:
        for name, cases in selected:
            for title, _, want, level in cases:
                print("%-22s %-8s %-4s %s" % (name, want, level if level is not None else "", title))
        return 0
    if not args.container:
        ap.error("--container is required")
    fails = total = 0
    for name, cases in selected:
        restart(args.container)
        steps = [dict(c[1], key="%s-%d" % (name, i)) for i, c in enumerate(cases)]
        res = inject(args.container, steps)
        print("[%s]" % name)
        for i, (title, _, want, level) in enumerate(cases):
            r = res.get("%s-%d" % (name, i), {})
            ok = verdict(want, level, r)
            total += 1
            fails += not ok
            print("  %s %-62s got %s/%s, want %s/%s" % ("pass" if ok else "FAIL", title[:62], r.get("rule_id"),
                                                        r.get("level"), want, level))
            if not ok:
                print("       %s %s" % (r.get("description") or r.get("error"), r.get("decoder") or ""))
    print("TOTAL: %d cases, %d failures" % (total, fails))
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())

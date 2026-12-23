#!/usr/bin/env python3
"""Builds sample Google Workspace audit events as Wazuh's gcp-pubsub module delivers them.

Each line of the output is {"integration": "gcp", "gcp": <Cloud Logging LogEntry>}, the JSON the module hands to
analysisd. The LogEntry follows the shape of Google's published Workspace samples
(https://docs.cloud.google.com/logging/docs/audit/gsuite-login-samples): a protoPayload AuditLog whose metadata is
the Admin console's own event (ccc_hosted_reporting.ActivityProto: an "event" list of eventType, eventName and
parameter objects). Accounts, addresses and the district are made up: the .example domain and documentation
IP ranges (RFC 5737).

The events tell one story at a fictional school district, Ridgeview ISD, over about two hours:

  1. ordinary activity: staff and students sign in, a teacher resets a student's password, a student lets a
     study app see the files it makes (drive.file, not raised);
  2. a password spray from one address across 18 student accounts, then a brute force on one teacher;
  3. a business office clerk's account is taken over: a sign-in Google marks suspicious, 2-Step Verification
     turned off, mail forwarded to an outside address (payroll-redirect fraud);
  4. Google blocks a suspicious sign-in and suspends an account whose password leaked;
  5. consent phishing: 12 students give a fake "homework helper" app access to their Gmail and Drive;
  6. a hijacked IT technician account makes a new super admin, turns off 2-Step Verification enforcement for
     the students' org unit and starts a data transfer.

    python3 make_samples.py                      # writes google_workspace_k12_demo.jsonl next to this script
    python3 make_samples.py --start 2027-01-20T14:00:00Z --out /tmp/demo.jsonl
"""
import argparse
import datetime as dt
import json
import random
from pathlib import Path

DOMAIN = "ridgeview.k12.example"
ORG = "organizations/482910337165"
LOGIN = "login.googleapis.com"
ADMIN = "admin.googleapis.com"
OAUTH = "oauth2.googleapis.com"

STAFF_IPS = ["198.51.100.%d" % i for i in range(20, 40)]       # the district's own egress addresses
SPRAY_IP = "203.0.113.77"
ATTACKER_IP = "203.0.113.145"


def p_str(name, value):
    return {"type": "TYPE_STRING", "label": "LABEL_OPTIONAL", "name": name, "value": value}


def p_multi(name, values):
    return {"type": "TYPE_STRING", "label": "LABEL_REPEATED", "name": name, "multiStrValue": list(values)}


def p_bool(name, value):
    return {"type": "TYPE_BOOL", "label": "LABEL_OPTIONAL", "name": name, "boolValue": value}


class Builder:
    def __init__(self, start):
        self.t = start
        self.n = 0
        self.lines = []

    def tick(self, seconds):
        self.t += dt.timedelta(seconds=seconds)

    def add(self, service, method, event_type, event_name, params, principal=None, ip=None, severity="NOTICE",
            log="data_access", success=None):
        self.n += 1
        ts = self.t.strftime("%Y-%m-%dT%H:%M:%S.") + "%03dZ" % (self.n % 1000)
        event = {"eventType": event_type, "eventName": event_name, "parameter": params}
        if success is not None:
            event["status"] = {"success": success}
        proto = {
            "@type": "type.googleapis.com/google.cloud.audit.AuditLog",
            "authenticationInfo": {"principalEmail": principal} if principal else {},
            "requestMetadata": {"callerIp": ip} if ip else {},
            "serviceName": service,
            "methodName": method,
            "resourceName": ORG,
            "metadata": {
                "@type": "type.googleapis.com/ccc_hosted_reporting.ActivityProto",
                "activityId": {"timeUsec": str(int(self.t.timestamp() * 1e6)), "uniqQualifier": str(7_000_000 + self.n)},
                "event": [event],
            },
        }
        if ip:
            proto["requestMetadata"].update({"requestAttributes": {}, "destinationAttributes": {}})
        entry = {
            "protoPayload": proto,
            "insertId": "gws%08d" % self.n,
            "resource": {"type": "audited_resource", "labels": {"service": service, "method": method}},
            "timestamp": ts,
            "severity": severity,
            "logName": "%s/logs/cloudaudit.googleapis.com%%2F%s" % (ORG, log),
            "receiveTimestamp": ts,
        }
        self.lines.append({"integration": "gcp", "gcp": entry})

    # Login audit ---------------------------------------------------------------------------------------------
    def login_success(self, user, ip, suspicious=False):
        self.add(LOGIN, "google.login.LoginService.loginSuccess", "login", "login_success",
                 [p_str("login_type", "google_password"), p_multi("login_challenge_method", ["password"]),
                  p_bool("is_suspicious", suspicious)], user, ip, success=True)

    def login_failure(self, user, ip):
        self.add(LOGIN, "google.login.LoginService.loginFailure", "login", "login_failure",
                 [p_str("login_type", "google_password"), p_multi("login_challenge_method", ["password"])], user, ip)

    def logout(self, user, ip):
        self.add(LOGIN, "google.login.LoginService.logout", "login", "logout",
                 [p_str("login_type", "google_password")], user, ip)

    def account_warning(self, name, method, affected, ip):
        self.add(LOGIN, "google.login.LoginService." + method, "account_warning", name,
                 [p_str("affected_email_address", affected)], None, ip, success=True)

    def twosv_disable(self, user, ip):
        self.add(LOGIN, "google.login.LoginService.2svDisable", "2sv_change", "2sv_disable", [], user, ip,
                 success=True)

    def forwarding(self, user, ip, dest):
        self.add(LOGIN, "google.login.LoginService.emailForwardingOutOfDomain", "email_forwarding_change",
                 "email_forwarding_out_of_domain", [p_str("email_forwarding_destination_address", dest)], user, ip,
                 success=True)

    # Admin audit ---------------------------------------------------------------------------------------------
    def admin(self, method, event_type, name, params, actor, ip):
        self.add(ADMIN, "google.admin.AdminService." + method, event_type, name, params, actor, ip, log="activity")

    # OAuth Token audit ---------------------------------------------------------------------------------------
    def authorize(self, user, ip, app, client_id, scopes):
        self.add(OAUTH, "google.identity.oauth2.GetToken", "auth", "authorize",
                 [p_str("app_name", app), p_str("client_id", client_id), p_str("client_type", "WEB"),
                  p_multi("scope", scopes)], user, ip, severity="INFO", log="activity")


def story(start, seed=7):
    rnd = random.Random(seed)
    b = Builder(start)
    students = ["s%06d@students.%s" % (240100 + i, DOMAIN) for i in range(40)]
    teachers = ["%s@%s" % (n, DOMAIN) for n in
                ("jmartinez", "kpatel", "lthompson", "rnguyen", "dwilliams", "acooper", "bhughes", "mgarcia")]
    clerk = "payroll.clerk@" + DOMAIN
    tech = "it.tech2@" + DOMAIN
    superadmin = "it.director@" + DOMAIN

    # 1. Ordinary activity
    for u in teachers + students[:20]:
        b.login_success(u, rnd.choice(STAFF_IPS))
        b.tick(rnd.randint(5, 40))
    b.admin("changePassword", "USER_SETTINGS", "CHANGE_PASSWORD", [p_str("USER_EMAIL", students[3])],
            teachers[1], STAFF_IPS[4])
    b.authorize(students[5], STAFF_IPS[7], "Kami for Google Drive", "1092004311.apps.googleusercontent.com",
                ["https://www.googleapis.com/auth/drive.file", "openid", "email"])
    for u in teachers[:3]:
        b.logout(u, rnd.choice(STAFF_IPS))
        b.tick(rnd.randint(30, 90))

    # 2. Password spray across student accounts, then a brute force on one teacher
    b.tick(600)
    for u in rnd.sample(students, 18):
        b.login_failure(u, SPRAY_IP)
        b.tick(rnd.randint(8, 25))
    b.tick(300)
    for _ in range(11):
        b.login_failure(teachers[4], SPRAY_IP)
        b.tick(rnd.randint(5, 15))

    # 3. Business office takeover
    b.tick(900)
    b.login_success(clerk, ATTACKER_IP, suspicious=True)
    b.tick(240)
    b.twosv_disable(clerk, ATTACKER_IP)
    b.tick(180)
    b.forwarding(clerk, ATTACKER_IP, "ridgeview.payroll.records@gmail.com")

    # 4. Google's own warnings
    b.tick(420)
    b.account_warning("suspicious_login", "suspiciousLogin", teachers[6], "203.0.113.201")
    b.tick(600)
    b.account_warning("account_disabled_password_leak", "accountDisabledPasswordLeak", teachers[7], "203.0.113.9")

    # 5. Consent phishing aimed at students
    b.tick(900)
    for u in students[20:32]:
        b.authorize(u, rnd.choice(STAFF_IPS), "Homework Helper Pro", "830119547723.apps.googleusercontent.com",
                    ["https://mail.google.com/", "https://www.googleapis.com/auth/drive.readonly", "openid", "email"])
        b.tick(rnd.randint(40, 120))

    # 6. Hijacked IT technician account
    b.tick(600)
    b.login_success(tech, ATTACKER_IP, suspicious=False)
    b.tick(120)
    b.admin("createUser", "USER_SETTINGS", "CREATE_USER", [p_str("USER_EMAIL", "helpdesk.svc@" + DOMAIN)], tech,
            ATTACKER_IP)
    b.tick(60)
    b.admin("assignRole", "DELEGATED_ADMIN_SETTINGS", "ASSIGN_ROLE",
            [p_str("ROLE_NAME", "_SEED_ADMIN_ROLE"), p_str("USER_EMAIL", "helpdesk.svc@" + DOMAIN)], tech, ATTACKER_IP)
    b.tick(90)
    b.admin("enforceStrongAuthentication", "SECURITY_SETTINGS", "ENFORCE_STRONG_AUTHENTICATION",
            [p_str("ORG_UNIT_NAME", "Ridgeview ISD/Students"), p_str("OLD_VALUE", "true"), p_str("NEW_VALUE", "false")],
            tech, ATTACKER_IP)
    b.tick(150)
    b.admin("createDataTransferRequest", "USER_SETTINGS", "CREATE_DATA_TRANSFER_REQUEST",
            [p_str("USER_EMAIL", superadmin), p_str("DESTINATION_USER_EMAIL", "helpdesk.svc@" + DOMAIN)], tech,
            ATTACKER_IP)
    return b.lines


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--start", default="2027-01-20T14:00:00Z", help="time of the first event (UTC, ISO 8601)")
    ap.add_argument("--out", default=str(Path(__file__).with_name("google_workspace_k12_demo.jsonl")))
    args = ap.parse_args()
    start = dt.datetime.fromisoformat(args.start.replace("Z", "+00:00"))
    lines = story(start)
    with open(args.out, "w") as fh:
        for obj in lines:
            fh.write(json.dumps(obj, separators=(",", ":")) + "\n")
    print("%d events written to %s" % (len(lines), args.out))


if __name__ == "__main__":
    main()

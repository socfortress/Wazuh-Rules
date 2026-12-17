# Rule tests (202000-202799, 203000-203399, 204000-204118, 205000-205099, 300001-300007, MISP, OpenCTI, AbuseIPDB, Defender for Endpoint, YARA, Sysmon config reload, Sysmon Events 6, 16-25 and 29, Event 7 exclusions, PowerShell 100550, CDB lists)

Tests for these rule files in a throwaway local `wazuh/wazuh-manager` container. Nothing touches a live
manager.

| File | Rules |
|---|---|
| `Windows_Sysmon/202000-sysmon_lsass_dump_injection.xml` | 202000-202005 |
| `Active Directory Attacks/202100-ad_kerberos_dcsync.xml` | 202100-202105 |
| `AWS/202200-amazon_aws_cloudtrail_guardduty.xml` | 202200-202226 |
| `GitHub/202300-github_audit.xml` | 202300-202309 |
| `GCP/202400-gcp_audit_scc.xml` | 202400-202434 |
| `Office 365/202500-office365_bec.xml` | 202500-202542 |
| `Microsoft Entra ID/202600-entra_id_risk.xml` | 202600-202604 |
| `Claude Desktop/202700-claude_desktop.xml` | 202700-202717 |
| `Windows_Sysmon/128101-MITRE_TECHNIQUES_FROM_SYSMON_EVENT29.xml` | 128101-128114 (and their parent, 109212) |
| `Sysmon New Events/109100-win_sysmon_new_events.xml` | 109203-109205, 109208 |
| `Windows_Sysmon/116101-MITRE_TECHNIQUES_FROM_SYSMON_EVENT17.xml` | 116101-116106 |
| `Windows_Sysmon/117101-MITRE_TECHNIQUES_FROM_SYSMON_EVENT18.xml` | 117101-117106 |
| `Windows_Sysmon/121101-MITRE_TECHNIQUES_FROM_SYSMON_EVENT22.xml` | 121101-121103 |
| `Windows_Sysmon/121201-MITRE_TECHNIQUES_FROM_SYSMON_EVENT6.xml` | 121201 |
| `MISP/100620-misp.xml` | 100620-100622 |
| `Endpoint Threats/203000-endpoint_threats_windows.xml` | 203000-203255 |
| `Endpoint Threats/203300-endpoint_threats_linux.xml` | 203300-203308 |
| `Microsoft IIS/204000-iis_nemesiis.xml` | 204000-204057 |
| `Mikrotik/204100-mikrotik_routeros.xml` | 204100-204118 |
| `WAF/205000-socfortress_waf.xml` | 205000-205071 |
| `Windows Sigma Rules/300001-win_sigma_rules_builtin.xml` | 300001-300007 |
| `OpenCTI/100623-opencti.xml` | 100623-100625 |
| `AbuseIPDB/100651-abuseipdb.xml` | 100651 |
| `Office Defender/109000-microsoft_defender.xml` | 109000-109005, 109010-109016 |
| `Windows_Sysmon/200070-sysmon_reload.xml` | 200070 |
| `Yara/200100-yara_rules.xml` | 200100-200103 |
| `Exclusion Rules/900000-exclusion_rules.xml` | 900123-900145, 900169-900186 (the Sysmon Event 7 exclusions) |
| `Windows Powershell/100535-win_powershell_rules.xml` | 100534, 100543, 100550 |
| `Windows_Sysmon/102101-MITRE_TECHNIQUES_FROM_SYSMON_EVENT3.xml` | 102503 |
| `Auditd/200110-auditd.xml` | 200120 |
| `Sysmon Linux/200150-sysmon_for_linux_rules.xml` | 200204 |
| `Windows_Sysmon/sysmon_sensor_health_rules.xml` | 200640-200641 (the Sysmon config reload's failures) |

```sh
bash tests/run_tests.sh                      # every phase
bash tests/run_tests.sh --phase gcp --keep   # one phase, keep the container afterwards
python3 -I tests/cases.py --list             # print the cases
```

`run_tests.sh` installs every `.xml` of the repository the way `wazuh_socfortress_rules.sh` does, and the CDB lists
with that script's own `install_lists`, fails if `wazuh-analysisd -t` names one of these rules, then runs `cases.py`.
It runs `install_lists` a second time after adding a line of its own to the installed `bash_profile`, and fails unless
that run keeps the list, says it did, and leaves `ossec.conf` as it was. A third run, with a link where `common-ports`
goes, must keep the link and write nothing through it. The events go through analysisd's
queue socket the way the agent and the cloud modules send them (`Agentic AI Attacks/tests/inject.py`), so
they take the production decode path: Windows events as eventchannel messages, cloud events as the JSON
the aws-s3, gcp-pubsub, github, office365 and ms-graph modules send.

Every rule above level 0 has at least one case that must end on it, at its level (`cases.py` refuses to
run otherwise). Level-0 rules leave nothing in `archives.json` to check, so their cases expect no alert.
Near misses must not end on the rule. Controls must stay on the rule they ended on before: stock rules
(60602, 80253, 89501, 89502, 91311, 91700, 92400, 99836), SOCFortress rules (100622, 100625, 109210, 200620, 900007,
900210) and the Agentic AI Attacks rules 210100 (AWS) and 211095 (a DNS query).
The `sysmon_eid29` phase also checks that an Event 29 whose RuleName these rules don't know stays on the parent
109212 at level 3.
The `sysmon_events` phase sends Sysmon Events 6 and 16-25. Wazuh 4.4 and later have a level-0 rule for each
(61608, 61644-61653), and analysisd tries those before any rule hung beside them on 61600, so the SOCFortress rules
for these events hang on Wazuh's. Events 19, 20, 21 and 25 always alert (Wazuh's own 89501 and 89502 take a script
or command line consumer first), Events 17 and 18 only under a RuleName the MITRE rules know, and Events 23 and 24
never. The controls check that the Git and PDQ Inventory exclusions still apply under the pipe and DNS rules.
The `misp` phase sends the events `MISP/custom-misp.py` writes to analysisd's queue, from an agent's alert and from
the manager's own, with and without the `integration` field that older copies of the script leave out.
The `aws_denied_sweep` and `aws_dryrun_burst` phases check that the Agentic AI burst rules 210111 and 210110 still
count refused calls to the APIs the AWS rules watch.
The `endpoint_*` phases send each Endpoint Threats rule its Sysmon, Security, System, Application, PowerShell
or auditd event. Some of those events are ones a stock level-0 rule or a SOCFortress exclusion takes first (reg.exe
starts, DNS queries, curl writing a DLL), and they must still end on the Endpoint Threats rule. `tests/rule_parents.py`
writes the parent lists that make that work (see the [Endpoint Threats README](../Endpoint%20Threats/README.md#rule-order)).
The `nemesiis_*` phases send IIS W3C log lines the way the agent reads them (`log_format` iis), and Sysmon, Security
and ASP.NET Application events. `nemesiis_sequence` checks that 204011 needs the same IIS worker to compile VB.NET
code first, and that 204057 counts five ViewState failures. analysisd matches events on several threads, so two
events sent 2 ms apart can be matched in either order: a case wrapped in `after()` is sent only once the earlier
cases have their verdicts.
The `socfortress_waf` phase sends the WAF's log forwarder messages as remoted passes them on (RFC 5424 without the `<PRI>`), one case per attack family in blocked and detected form, the score thresholds with a near miss each, and the 5 and 24 blocked requests of one address that 205070 and 205071 count, each sent after the verdict of the one before.
The `windows_sigma` phase sends the Windows Sigma rules their Security (4662, 5136, 4698), System (7045) and
Application (Audit-CVE) events, the Audit-CVE event as a warning, an error and an information event.
The `opencti` phase sends the events `OpenCTI/custom-opencti.py` writes to analysisd's queue, from an agent's
alert and from the manager's own: matches, one with 100 labels, and failed lookups.
The `abuseipdb` phase sends the events `AbuseIPDB/custom-abuseipdb.py` writes to analysisd's queue: an address
AbuseIPDB reports, from an agent's alert (one with an IPv6 address, whose location the script escapes), from one
without an address and from the manager's own, and, as near misses that must not end on 100651, one reported at
confidence 0, one AbuseIPDB has no report of and a refused call. `test_abuseipdb.py` runs the script itself (below).
The `exclusions_event7` phase sends each Sysmon Event 7 exclusion a validly signed Symantec Endpoint Protection DLL
load that a Windows Sysmon rule alerts on (the DLL Side-Loading tag ends on 106120 at level 3), and it must end on the
exclusion at level 1. An unsigned DLL at the same path must stay on 106118 at level 10, and an expired signature,
another program or another folder on 106120.
The `windows_powershell` phase sends the classic Windows PowerShell log's event 400 (an engine starts), which ends on
100550, and 403, which ends on its parent 100534.
The `cdb_lists` phase sends the four rules that read a CDB list their events. 100543 takes a PowerShell script block
that is exactly a cmdlet of `malicious-powershell` (with parameters, or in lower case, it stays on 100541), and the
controls show the cmdlets other rules take first (stock 91806 Get-NetUser, 101318 Get-DomainUser). 102503 takes a
Sysmon network connection to a port outside `common-ports`, before the technique rules and stock 92107 can, but not
one to port 443, nor PowerShell's, which stock 92101 takes first at level 0. 200204 does the same for Sysmon for
Linux, reading the same list: a connection to port 443 stays on 200152, and the Wazuh and Zabbix agents' own
connections on the discard rule 200200 (level 0). 200120 takes an auditd PATH record naming a listed shell startup
file, while a `.bashrc` under `/home` ends on 200121 and another file under `/etc/profile.d` on 200112. Each port case
has its own destination address, since 102502 and 200203 count connections to one.
The `sysmon_config_reload` phase sends the lines `sysmon_config_reload.ps1` writes to a Windows agent's
`active-responses.log`, one per step of a Sysmon config reload. A completed summary and a service the script had to
start end on 200070 (Active_Response's 600002 matches them too, at the same level, but 200070 loads first), a failed
reload on 200640 and a summary with a warning on 200641.
The `office_defender` phase sends the events `Office Defender/defender_for_endpoint_alerts.py` and
`defender_for_endpoint_non_alert.py` write to analysisd's queue: an alert of each severity (one from a Linux agent),
an indicator, a machine, an alert related to the domain, a recommendation, an exposure score, software and a machine
vulnerability. A query no rule reads stays on 109000, and the location and key the scripts used to send,
`office_defender`, end on none of these rules. `test_defender_for_endpoint.py` runs the scripts themselves (below).
The `yara` phase sends the lines `Yara/yara_full_scan.sh` writes to a Linux agent's `active-responses.log`. A match
ends on 200103, whose description names the YARA rule: of a rule with metadata on a path with spaces, of one without
metadata, the decoder's old sample, and matches with words or a size Wazuh's generic syslog rules look for (`attack`,
a failed login, a line of 1025 bytes or more). A warning ends on 200102, and the errors the script writes when YARA
can't read a file or map one too large for the script's memory limit, finds no compiled ruleset or a source ruleset in
its place, or isn't installed, on 200101. Their parent 200100 is level 0, so analysisd tries it before those generic
rules, which took every error and some matches while it was level 1. Another `wazuh-yara:` line stays on 200100, and a
match without the `wazuh-yara:` prefix ends on none of these rules. `test_yara_full_scan.py` runs the script itself
(below).
The `mikrotik` phase sends RouterOS 7.25.3's own messages (captured from a Cloud Hosted Router) the way the manager's
syslog listener passes them on: with the BSD header of `remote-log-format=syslog`, and in the default format, which is
the topics and the message alone. Logins, failures, WireGuard and VPN sessions, and configuration changes end on their
rules, a change with the words RouterOS puts first ("changed script settings") or no command at all (a password)
included; eight failures from one address end on 204104. The REST API's address-less login line, a PPP status line,
the part of a long message after the first, a link coming up, another device's "changed by" line and a message with a
logging prefix end on none of these rules, and sshd's failed password stays on Wazuh's 5760.
Each phase starts with a manager restart, so the frequency rules (202102, 202204, 202309, 204057, 204104, 210110,
210111) count only that phase's events.

Requires Docker with a few GB free, `python3` and `openssl`. The image downloads its vulnerability feed
on first boot (several GB within minutes); the script stops that and turns vulnerability detection off.

## Messages from `wazuh-analysisd -t`

`run_tests.sh` also compares everything `wazuh-analysisd -t` prints about the installed ruleset with
`analysisd_known.txt`. Each line there would be a message about a rule that Wazuh ignores, and there are none today:
the script keeps the image's own `<ruleset>` block and adds only the two exclusions the
[Auditd README](../Auditd/README.md) adds, so Wazuh's own CDB lists load with it. A message that isn't listed fails the
run, and so does a listed one that is gone, so a change can't break a rule unseen and the file stays true. The check
applies to the default image only, and leaves out messages about the host rather than the ruleset (analysisd's file
descriptor limit, which GitHub's runners don't let it raise). analysisd prints at
most 50 messages per rule file and drops the earliest (`ERRORLIST_MAXSIZE` in its source), so a file with more
problems than that is only partly listed: of 53 exclusion rules ignored for naming the group `sysmon_event_7`, 50 were.

## Every `pack.yml`

```sh
pip install pyyaml
python3 -I tests/check_packs.py                          # each pack.yml against the repository
python3 -I tests/check_packs.py --ranges                 # every pack's rule ID ranges, in order
docker create --name stock wazuh/wazuh-manager:4.14.11
docker cp stock:/var/ossec/ruleset/rules /tmp/stock-rules && docker rm stock
python3 -I tests/check_packs.py --stock /tmp/stock-rules # also against Wazuh's own rule IDs
```

`check_packs.py` fails when a rule or decoder file isn't listed in its folder's `pack.yml` (or isn't directly inside a
pack folder), when two files share a name, when a rule ID is used twice or falls outside its pack's ranges, when two
packs' ranges overlap, and when a prerequisite names a rule the pack doesn't have. It also fails when a rule reads a CDB
list that its folder doesn't ship, that `install_lists` doesn't install or that no `cdb_list` prerequisite names, when
`install_lists` installs a list no rule reads, and when a list has a line Wazuh would drop or read as another key (no
`:`, spaces around the key, a `"`) or a key twice, and when a rule's `<mitre>` names a technique ID that
`Agentic AI Attacks/tools/wazuh_mitre_techniques.txt` doesn't list (one analysisd doesn't load from Wazuh's MITRE
database, so it warns on every alert of the rule). With `--stock` it also fails when a range holds one of Wazuh's own
rule IDs. CI (`.github/workflows/ci.yml`) runs it and `run_tests.sh` on every pull
request and every push to `main`.

## Naming the CDB lists in `ossec.conf`

```sh
python3 -I -B -m unittest discover -s tests -p test_declare_cdb_lists.py -v
```

`install_lists` names the lists in the manager's `<ruleset>` with `tools/declare_cdb_lists.py`, run by the manager's
own Python (3.8 or later). The tests check that it adds only the lists the file doesn't already name (comments left
out, a list named as its `.cdb` counted), with the indentation and line endings of the block, that a second run
changes nothing, and that a file with no `<ruleset>` or a path outside `etc/lists` is refused untouched.

## The AbuseIPDB integration script

```sh
python3 -I -B -m unittest discover -s tests -p test_abuseipdb.py -v
```

`test_abuseipdb.py` runs `AbuseIPDB/custom-abuseipdb.py` the way `wazuh-integratord` runs it: with the arguments
Wazuh 4.14 passes, from an `integrations` folder beside `logs` and `queue/sockets`, with a stand-in for `requests`
that answers as AbuseIPDB's v2 check API does (nothing leaves the machine) and a socket in place of analysisd's queue.
It checks the event the script sends for a reported address, one nobody reported and a refused call; that the location
of an agent with an IPv6 address is escaped as analysisd reads it; that an alert without a source address asks
AbuseIPDB nothing, and one without `full_log` still works; that the request has a timeout; and that the API key, which
integratord passes on the command line, reaches neither `integrations.log` nor the script's output, with or without
debug.

## The Defender for Endpoint scripts

```sh
python3 -I -B -m unittest discover -s tests -p test_defender_for_endpoint.py -v
```

`test_defender_for_endpoint.py` runs `Office Defender/defender_for_endpoint_alerts.py` and
`defender_for_endpoint_non_alert.py` with a stand-in for `urllib.request.urlopen` that answers as Entra ID's token
endpoint and the Defender for Endpoint API do (nothing leaves the machine, and a host it doesn't know fails as an
unknown host does), and a socket in place of analysisd's queue. It checks that every event has the location and the
`microsoft_defender` object that 109000 reads and a query one of its children reads, that every query those rules read
is sent, and that every request goes to the API the token is for, `api.securitycenter.microsoft.com`.

## The YARA scan script

```sh
python3 -I -B -m unittest discover -s tests -p test_yara_full_scan.py -v
```

`test_yara_full_scan.py` runs `Yara/yara_full_scan.sh` as root's crontab runs it, in a throwaway `ubuntu:24.04`
container with Ubuntu's YARA and a ruleset compiled by its `yarac`. A scan that finds a rule with metadata on a path
with spaces, a rule without metadata, a string that matches too often (YARA warns), a file it can't read (root runs
without the capabilities that let it read any file), a 200 MB file (more than the script's `ulimit -v` lets YARA map)
and a file found by its extension must write exactly the lines the `yara` phase sends, and exit 0. Without the
compiled ruleset, with a source ruleset in its place, and without YARA, the script must write one error, scan nothing
and exit 1. It needs Docker, and network access for `apt` in the container; without Docker it is skipped, unless `CI`
is set.

## The release tool

```sh
pip install pyyaml
python3 -I -B -m unittest discover -s tests -p test_release.py -v
```

`test_release.py` builds manifests from throwaway git histories (edits on a merged branch, a rename, a deleted file,
CRLF line endings), signs and verifies bundles with throwaway keys and tampers with them, and runs
`tools/publish_release.sh` against a local repository and a fake `gh`: a first release, the same one again, a later
and an earlier one, a conflict, and a `release` branch that moves while a release is being published. The signing tests
need an OpenSSL 3 binary (`WAZUH_RULES_OPENSSL`, else `openssl`) and are skipped without one, unless
`WAZUH_RULES_REQUIRE_OPENSSL=1` (as in CI) makes that a failure.

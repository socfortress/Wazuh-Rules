# Rule tests (202000-202799, 203000-203399, 204000-204099, Sysmon Event 29)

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
| `Endpoint Threats/203000-endpoint_threats_windows.xml` | 203000-203255 |
| `Endpoint Threats/203300-endpoint_threats_linux.xml` | 203300-203308 |
| `Microsoft IIS/204000-iis_nemesiis.xml` | 204000-204057 |

```sh
bash tests/run_tests.sh                      # every phase
bash tests/run_tests.sh --phase gcp --keep   # one phase, keep the container afterwards
python3 -I tests/cases.py --list             # print the cases
```

`run_tests.sh` installs every `.xml` of the repository the way `wazuh_socfortress_rules.sh` does, fails if
`wazuh-analysisd -t` names one of these rules, then runs `cases.py`. The events go through analysisd's
queue socket the way the agent and the cloud modules send them (`Agentic AI Attacks/tests/inject.py`), so
they take the production decode path: Windows events as eventchannel messages, cloud events as the JSON
the aws-s3, gcp-pubsub, github, office365 and ms-graph modules send.

Every rule above level 0 has at least one case that must end on it, at its level (`cases.py` refuses to
run otherwise). Level-0 rules leave nothing in `archives.json` to check, so their cases expect no alert.
Near misses must not end on the rule. Controls must stay on the rule they ended on before: stock rules
(80253, 91311, 91700, 92400, 99836), SOCFortress rules (109210) and the Agentic AI Attacks AWS rule 210100.
The `sysmon_eid29` phase also checks that an Event 29 whose RuleName these rules don't know stays on the parent
109212 at level 3.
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
Each phase starts with a manager restart, so the frequency rules (202102, 202204, 202309, 204057, 210110, 210111)
count only that phase's events.

Requires Docker with a few GB free, `python3` and `openssl`. The image downloads its vulnerability feed
on first boot (several GB within minutes); the script stops that and turns vulnerability detection off.

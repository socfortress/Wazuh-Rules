[<img src="../images/logo_orange.svg" align="right" width="100" height="100" />](https://www.socfortress.co/)

# Agentic AI Attacks [![Awesome](https://img.shields.io/badge/SOCFortress-Worlds%20First%20Free%20Cloud%20SOC-orange)](https://www.socfortress.co/trial.html)
> Agentic attack frameworks hand an intrusion to AI agents that plan, run real attack tools and keep going until they reach a goal: ARTEX, Cairn, PentAGI, HexStrike, CyberStrikeAI, Strix, Hermes Agent and about 60 more. These rules detect them in the telemetry Wazuh already collects.

The detections come from [ThreatDefence agentic-attack-detections](https://github.com/ThreatDefence/agentic-attack-detections) (MIT). Each upstream rule was built from the framework's source code or from public reporting on its use. This folder converts them to Wazuh rules for the log sources this repository decodes, and wires the upstream Suricata and YARA rulesets into Wazuh alerts.

Upstream calls every rule experimental, and so do we. A match is a lead, not a verdict. Authorized testers who use these tools will also trigger them. Baseline the rules on your own data before you page on them.

[![MIT License][license-shield]][license-url]
[![LinkedIn][linkedin-shield]][linkedin-url]
[![your-own-soc-free-for-life-tier](https://img.shields.io/badge/Get%20Started-FREE%20FOR%20LIFE%20TIER-orange)](https://www.socfortress.co/trial.html)

## What is in this folder

| File | Rule IDs | Fires on | Rules | Built |
|---|---|---|---|---|
| `210000-agentic_ai_suricata.xml` | 210000-210002 | Alerts from the ThreatDefence Suricata ruleset in `eve.json` | 3 | by hand |
| `210100-agentic_ai_aws.xml` | 210100-210111 | AWS CloudTrail from the Wazuh AWS module, including two burst correlations | 8 | by hand |
| `210200-agentic_ai_yara.xml` | 210200-210201 | Matches of the ThreatDefence YARA rules from the SOCFortress YARA scan (`Yara/`) | 2 | by hand |
| `211000-agentic_ai_windows.xml` | 211000-211999 | Sysmon for Windows: Event 1 (163), 11 (49), 13 (3), 22 (20) | 235 | generated |
| `212000-agentic_ai_linux.xml` | 212000-212999 | Sysmon for Linux (`Sysmon Linux/`): Event 1 (232), 11 (112) | 344 | generated |
| `213000-agentic_ai_web.xml` | 213000-213999 | Apache and Nginx access logs (stock `web-accesslog` decoder) | 86 | generated |
| `COVERAGE.md` | | What became of each of the 349 upstream Sigma files: its Wazuh rule IDs, or why it was not converted | | generated |
| `tools/` | | `build_rules.py` (the converter), `id_map.json` (rule ID allocation), `wazuh_mitre_techniques.txt`, `requirements.txt` | | |
| `tests/` | | `run_tests.sh`: replays every upstream test event through a real wazuh-analysisd | | |

The block 210000-219999 is reserved for these rules. The generated files are built from upstream commit `12e37af` (26 Nov 2026).

## Turning it on

`wazuh_socfortress_rules.sh` installs the XML files with the rest of the repository. The Sysmon and web rules work as soon as those logs reach the manager. The others need one step on the data source:

### Sysmon for Windows and Linux

Nothing to add when the agents already send Sysmon. A rule can only fire on events your Sysmon config writes. Event 1 is usually logged for every process. Events 11 (file created) and 22 (DNS query) are logged only for what the config includes, so file and DNS artifacts outside its include rules stay invisible. For Linux, deploy `Sysmon Linux/` (its decoder and 200150 rules) first.

### Web access logs

Collect Apache or Nginx access logs with the Wazuh agent (`<log_format>apache</log_format>` or `syslog`) so the stock `web-accesslog` decoder reads them. The rules expect the common or combined log format. IIS W3C logs are not covered.

### Suricata

Add the ThreatDefence ruleset to Suricata (7 or 8) and keep it current with `suricata-update`:

```bash
suricata-update add-source agentic-attack-detections https://github.com/ThreatDefence/agentic-attack-detections/releases/latest/download/agentic-attack-detections.rules
suricata-update
```

The Wazuh agent already reads `eve.json` in the SOCFortress Suricata setup (`Suricata/`). HTTP rules need cleartext or decrypted traffic; DNS and TLS SNI rules also work on encrypted traffic. Without these rules Suricata alerts keep their classtype level (100003/100004/100005). With them, a ThreatDefence alert takes the level of its `confidence` metadata: High 12, Medium 10, Low 7. Low means context only, such as an AI agent CLI user agent that staff also send.

### YARA

Add the ThreatDefence YARA rules ([`agentic-attack-detections-yara.zip`](https://github.com/ThreatDefence/agentic-attack-detections/releases/latest/download/agentic-attack-detections-yara.zip)) to the ruleset that `Yara/yara_full_scan.sh` compiles into `/usr/share/yara/yara_base_ruleset_compiled.yar`. Keep the `-m` flag so the scan prints each rule's meta: 210200 keys on `author="ThreatDefence"`, and 210201 lowers `confidence="low"` matches to level 7. Upstream suggests scanning container layers, home folders, `/tmp` and web roots. Add those to `folders_to_scan` if you can afford the scan time.

### AWS CloudTrail

Collect CloudTrail with the Wazuh AWS module. 210110 fires on 10 or more EC2 DryRun permission tests from one identity in 5 minutes. 210111 fires on a denied sweep across many APIs: 15 denied calls in 10 minutes from one identity, counting only calls to APIs other than the latest one. The `AWS/` rules claim CloudTrail events first; 210100, 210101, 210102 and 210105 also hang under their rule 202216 (a refused call), so refused calls to the APIs they watch still count toward 210110 and 210111, and an ARTEX user agent still alerts at 12. Refused attempts to turn off logging or detection stay on 202200 or 202201 (level 13) and don't count. 210102 also hangs under the level-12 `AWS/` rules, so an ARTEX user agent is named on the calls they take too; the level-13 ones (logging or detection turned off, AdministratorAccess attached) keep their alert. Infrastructure-as-code pipelines also test permissions, so baseline both before alerting.

### Indicators

Upstream publishes 580 sourced indicators (addresses, domains, hashes, user agents) as a STIX 2.1 bundle. To match them with the existing `OpenCTI/` or `MISP/` integration, import [`feeds/stix2.1-bundle.json`](https://github.com/ThreatDefence/agentic-attack-detections/blob/main/feeds/stix2.1-bundle.json) into the platform ([upstream steps](https://github.com/ThreatDefence/agentic-attack-detections/blob/main/docs/threat-intelligence-platforms.md)). The address indicators also ship as Suricata rules in the release file above.

## Levels and groups

| Upstream level | Wazuh level |
|---|---|
| critical | 14 |
| high | 12 |
| medium | 10 |
| low | 7 |
| informational | 3 |

`low` is 7, one above the generic stock Sysmon rules at level 6. One example is 92200, a script written under `Users`, whose unanchored `\.js` also matches `.json` files. On a tie, the stock rule is loaded first, wins, and the agentic context is lost.

Every rule carries the group `agentic_ai`, plus one of:

- `agentic_ai_framework` and `agentic_ai_<framework>` (for example `agentic_ai_artex`): signals of one framework, such as its command lines, files, user agents and probe markers.
- `agentic_ai_behavior`: an AI agent whatever the framework, for example an attack tool started by an AI agent CLI, an AI page reader, or AWS calls at machine speed.
- `agentic_ai_general`: an intrusion step seen in agent attacks that any attacker also takes (masquerading binaries, out-of-band DNS, webshell children). A hit says nothing about AI on its own.
- `agentic_ai_network_alert` and `agentic_ai_network_context` (Suricata), or `agentic_ai_yara`.

Descriptions start with `Agentic AI framework <name>:`, `Agentic AI behavior:` or `Agentic attack step (general intrusion):`. MITRE IDs come from the upstream tags. A technique the Wazuh 4.14 MITRE database lacks (T1588.007 Artificial Intelligence, T1685, T1699) is replaced by its parent technique or left out, and the rule's comment says so. analysisd would otherwise log a warning for every alert that carries it.

## Precedence

For each event, Wazuh picks one final rule. Among the children of a rule, level-0 children are tried first, then the others from the highest level down, and ties go to the rule loaded first.

- **Sysmon (generated):** each rule is a sibling of the stock and SOCFortress rules for its event type, under 61603 (Event 1), 61613 (11), 61615 (13), 61650/61644 (22), 200151 and 200155 (Linux). When a stock rule of a **higher** level matches the same event, that alert is kept and the agentic rule does not fire for it, so no alert is ever lowered. The stock level-0 rules that claim an event first (92025, 92028, 92042, 92069 for Event 1; 92216 for 11; 92300 for 13) are extra parents. Without them, an agentic match on, for example, a PowerShell script launch would end at level 0. 100100 and 121101, the SOCFortress level-3 catch-alls for Events 1 and 22, are extra parents for the same reason.
- **Web (generated):** children of 31100 and of 31108, the stock level-0 rule that claims simple 2xx/3xx requests.
- **Suricata:** 210000 hangs under 86601 and under 100003, 100004 and 100005, so it ends up final whichever claims the alert. Its level replaces the classtype level, as intended.
- **AWS:** under 80200 and the stock CloudTrail chain 80202, 80203 and 80250 (levels 3 to 5). The base rules are level 4 and 5, so they never lower a stock level, and they are final, which the burst rules need: `if_matched_sid` counts only events whose final rule is the counted one. Stock 80202 only matches event names in the `aws-eventnames` CDB list, so an event outside the list never alerts in stock Wazuh. These rules see every CloudTrail event.
- **YARA:** children of the SOCFortress YARA match rule 200103.

The generated rules never carry a `sysmon_event*` group. If they did, every stock rule that uses `if_group sysmon_event1` would become their child and could replace them with a lower-level alert.

## Cost

A generated Sysmon rule is tried on every event of its type until one matches, so these rules add analysisd CPU for that traffic. Other event types cost nothing, because the rules hang only under their own parents. Rules for a platform you do not collect never run.

Measured with Wazuh 4.14.7 (arm64, Docker on a laptop), 20,000 Sysmon Event 1 events per sample. Each figure is the median of six samples, taken in one session with the configurations interleaved:

| Sysmon Event 1 | Without these rules | With these rules |
|---|---|---|
| Windows | 683 µs/event | 1,104 µs/event (+421 µs, +62%) |
| Linux | 518 µs/event | 686 µs/event (+167 µs, +32%) |

At 100 Windows process creations per second, the added cost is about 4% of one core. At 1,000 per second it is about 42%. The same rules written only in PCRE2 cost +958 µs and +337 µs, which is why plain strings use `osmatch`. Absolute figures depend on the hardware; the relative cost is the useful number.

## How values are matched

The converter writes each Sigma value for the field as Wazuh decodes it. Most values are plain case-insensitive strings. They use Wazuh's `osmatch`, a plain string matcher that is case-insensitive, takes `|`, `^` and `$`, and treats every other character literally. It costs much less per event than PCRE2. Values that `osmatch` cannot express use PCRE2: wildcards inside the value, `|re` values, and values containing `| ^ $ < > &` (or quotes, on Linux).

- **Windows:** `windows_eventchannel` JSON-escapes Data values, so `C:\Windows` is `C:\\Windows` in the field and a quote is `\"`. It does not decode XML entities, so `2>/dev/null` reaches the rules as `2&gt;/dev/null`. Both forms match.
- **Linux:** the Sysmon for Linux decoder reads XML text, where `" ' & < >` can arrive as entities. Both forms match.
- **Paths:** a Windows rule drops path values written with `/` (a Linux path) and a Linux rule drops values written with `\`, for `Image`, `ParentImage`, `TargetFilename` and `CurrentDirectory` only. Rules for both platforms keep their command line values.
- **Web:** `cs-uri-stem` and `cs-uri-query` become patterns on the `url` field (path, then `?query`). The decoder does not extract the user agent, so `cs-user-agent` is matched in a quoted field after the request line. `cs-host`, `cs-referer` and `cs-headers` are not decoded, so the parts of a rule that need them were dropped (see `COVERAGE.md`).
- In PCRE2, Sigma's case-insensitive matching becomes `(?i)`, and `|re` values keep their own flags. `<`, `>` and `&` are written as `\x3c`, `\x3e` and `\x26`, so the rule files never need XML entities. Wazuh's rule parser does not decode them.
- A Sigma condition becomes one Wazuh rule per alternative (its disjunctive normal form). These are the "part N of M" rules, which share a description. A `not` on one field becomes `negate="yes"`.

## Not converted

| Upstream | Why |
|---|---|
| 51 proxy rules | No stock Wazuh decoder extracts the user agent and host these rules need. Their HTTP signatures also run in the Suricata ruleset. |
| 5 Azure, 1 Okta | Depends on how those logs are collected (azure-logs, ms-graph, Graylog). No mapping in this repository yet. |
| 2 macOS | Wazuh has no macOS process or file creation telemetry with these fields. |
| Correlations other than the two AWS bursts (Azure validate sweep, Azure password spray, remote tasklist fan-out) | Need fields or log sources this repository does not decode. |
| KQL hunts and Sentinel analytics, Zeek, WAF rules, Splunk and Elastic content | Other platforms. The Suricata and YARA rulesets are used directly (above). |
| Auditd | `EXECVE` splits arguments into `a0`, `a1` ... and has no parent process, so command line rules cannot be expressed faithfully. Use Sysmon for Linux. |

## Known limitations

- `Sysmon Linux/decoder-linux-sysmon.xml` ends each value at `\p/Data\p`, and OS_Regex ignores case. A command line containing `:/data ` (for example `docker run -v name:/data image`) is cut there, and a rule looking for the image name after it misses. This is one upstream test event (`tests/cases.py`, `KNOWN_DECODER_ISSUES`). Changing the decoder affects every Linux Sysmon rule, so it is not changed here.
- When two agentic rules match the same event, only the first one alerts (7 of the upstream test events). For example, an interactsh lookup matches both the out-of-band DNS rule and the request-collection DNS rule.
- 210111 approximates upstream's "15 distinct API names": Wazuh frequency rules cannot count distinct values (see AWS above).

## Updating from upstream

```bash
git clone https://github.com/ThreatDefence/agentic-attack-detections /tmp/agentic-attack-detections
python3 -m venv /tmp/aad-venv && /tmp/aad-venv/bin/pip install -r "Agentic AI Attacks/tools/requirements.txt"
/tmp/aad-venv/bin/python -I "Agentic AI Attacks/tools/build_rules.py" --upstream /tmp/agentic-attack-detections
PYTHON=/tmp/aad-venv/bin/python bash "Agentic AI Attacks/tests/run_tests.sh" --upstream /tmp/agentic-attack-detections
```

Review the XML diff before you commit, because these rules run on the manager. Then commit the regenerated XML, `COVERAGE.md` and `tools/id_map.json` together. `id_map.json` keeps every rule ID stable: a rule keeps its ID across runs, new rules get the next free ID, and the IDs of removed rules are never reused. Do not edit the generated XML by hand. Change `build_rules.py` and regenerate. The Suricata ruleset updates itself through `suricata-update`. The YARA and hand-written rules need a manual review when upstream changes them.

## Tests

`tests/run_tests.sh` starts a throwaway `wazuh/wazuh-manager:4.14.11` container with no published ports. It installs this repository's XML files the way `wazuh_socfortress_rules.sh` does, with the SOCFortress `<ruleset>` block, and checks that `wazuh-analysisd -t` reports nothing about these rules. Then it injects events into the real analysisd through its queue socket. Windows events use the agent's eventchannel wire format, so they take the production `windows_eventchannel` decode path.

- **Upstream fixtures:** every event in upstream `tests/sigma/fixtures` (true matches and near misses, 1,767 events across the targets) is built as the Sysmon or access log event of each target of its rule. A case passes when one of that rule's Wazuh rules is final exactly when the converted rule should match. For every event, the converter's boolean form must also agree with pySigma's evaluation of the original rule.
- **Hand-written cases:** 78 events for the Suricata, AWS (both bursts, with near misses) and YARA files, plus controls that must keep their existing rules (an ET alert stays 100004, ConsoleLogin stays 80253, a non-ThreatDefence YARA hit stays 200103).

Latest run: 1,845 cases and 0 failures (the one known decoder issue above, and 7 events where another agentic rule took the event first). There were no runtime warnings about these rules.

## Credits

Detection content: [ThreatDefence](https://threatdefence.com) and the contributors to [agentic-attack-detections](https://github.com/ThreatDefence/agentic-attack-detections), MIT licensed. Each upstream rule names its sources. The Wazuh conversion, the hand-written rules and the tests are by SOCFortress.

<!-- CONTACT -->
## Need Help?

SOCFortress - [![LinkedIn][linkedin-shield]][linkedin-url] - info@socfortress.co

<div align="center">
  <h2 align="center">Let SOCFortress Professional Services Take Your Open Source SIEM to the Next Level</h3>
  <a href="https://www.socfortress.co/contact_form.html">
    <img src="../images/Email%20Banner.png" alt="Banner">
  </a>


</div>

<!-- MARKDOWN LINKS & IMAGES -->
[license-shield]: https://img.shields.io/badge/Help%20Desk-Help%20Desk-blue
[license-url]: https://servicedesk.socfortress.co/help/2979687893
[linkedin-shield]: https://img.shields.io/badge/Visit%20Us-www.socfortress.co-orange
[linkedin-url]: https://www.socfortress.co/

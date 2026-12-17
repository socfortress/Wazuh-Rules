[<img src="../images/logo_orange.svg" align="right" width="100" height="100" />](https://www.socfortress.co/)

# Windows Sysmon [![Awesome](https://img.shields.io/badge/SOCFortress-Worlds%20First%20Free%20Cloud%20SOC-orange)](https://www.socfortress.co/trial.html)
> System Monitor (Sysmon) is a Windows system service and device driver that, once installed on a system, remains resident across system reboots to monitor and log system activity to the Windows event log. It provides detailed information about process creations, network connections, and changes to file creation time.

_We highly recommend Sysmon for your Wazuh deployment as it provides robust amounts of endpoint telemetery. Sysmon must be installed seperately and your Wazuh Agent must be instructed to collect the Sysmon logs from Event Viewer._

[![MIT License][license-shield]][license-url]
[![LinkedIn][linkedin-shield]][linkedin-url]
[![your-own-soc-free-for-life-tier](https://img.shields.io/badge/Get%20Started-FREE%20FOR%20LIFE%20TIER-orange)](https://www.socfortress.co/trial.html)


## [Sysmon Install Script](https://github.com/socfortress/Wazuh-Rules/blob/main/Windows_Sysmon/sysmon_install.ps1)
## Sysmon Config Used

The technique rules (`*-MITRE_TECHNIQUES_FROM_SYSMON_EVENT*.xml`) are written for the SOCFortress Sysmon
configuration, which a licensed CoPilot syncs from SOCFortress as its default Sysmon config. They match the RuleName
that the configuration's filter gives an event, exactly:
`technique_id=T1546.008,technique_name=Accessibility Features`. Some of them, such as Event 29's below, match
RuleNames of its own.

`sysmon_install.ps1` installs Sysmon64 with [sysmon-modular](https://github.com/olafhartong/sysmon-modular)'s balanced
configuration instead, `sysmonconfig.xml` from its
[latest release](https://github.com/olafhartong/sysmon-modular/releases/latest). sysmon-modular names its filters the
same way, but with mostly other names: fewer than 1 in 10 of the RuleNames these rules match are sysmon-modular's, so
with it most technique rules never fire. SwiftOnSecurity's sysmon-config names its filters with older IDs, such as
`T1089,Tamper-Defender`, so with it none do. The rules that read the event itself, such as 102503 and 202000-202005
below, work with any configuration that logs their events.

## Uncommon destination ports (102503)

102503 (level 10) alerts on a Sysmon network connection (event 3) to a destination port that isn't in `common-ports`.
It hangs on every rule of the group `sysmon_event3`, so it is tried before the level-3 technique rules and Wazuh's
92107 (level 4): a connection to an uncommon port ends on 102503, not on a technique rule it would also match. Wazuh's 92101
(PowerShell over TCP, level 0) is tried first and isn't in that group, so PowerShell's TCP connections never reach
102503.

`common-ports` holds the ports that are normal on your network, one `PORT:` per line. `wazuh_socfortress_rules.sh`
copies it to `/var/ossec/etc/lists` and names it in the `<ruleset>`, but keeps a `common-ports` your manager already
has, so your additions survive the next run: see [CDB lists](../README.md#cdb-lists). The manager reads an edited list
at its next restart. Without the list, Wazuh ignores 102503 (warning 7616). Sysmon for Linux's 200204 reads the same
list.

## LSASS access, memory dumps and code injection (202000-202099)

`202000-sysmon_lsass_dump_injection.xml` fills gaps in the stock ruleset found by replaying public
attack recordings (stock rule 92900 only knows the LSASS access masks 0x1010 and 0x40). These rules
read the event itself, not the Sysmon configuration's RuleName, so they work with any configuration
that logs Events 1, 8, 10 and 11.

| Rule | Level | What it detects |
|---|---|---|
| 202000 | 14 | LSASS opened with full access (0x1fxxxx), except by security products in Program Files, Sysmon, wininit and csrss |
| 202001 | 14 | LSASS opened by rundll32, regsvr32, mshta, wscript, cscript or cmd |
| 202002 | 14 | Memory dump through comsvcs.dll MiniDump |
| 202003 | 12 | A `.dmp` file written by anything but Windows Error Reporting |
| 202004 | 12 | DLL injection through `mavinject.exe /INJECTRUNNING` |
| 202005 | 12 | A remote thread created by anything but dwm, csrss, wininit, services or smss |

## Sysmon Event 29: executable file written (109212, 128101-128199)

Sysmon 15.0 added Event 29, FileExecutableDetected, which needs a configuration with schemaversion 4.90 or later. It
logs an executable file being written (detected by its PE content, whatever the extension) with its hashes. It is
audit only: nothing is blocked. The stock ruleset has no rule for it, so without these rules every Event 29 stays
at level 0.

The parent, 109212 in `Sysmon New Events/109100-win_sysmon_new_events.xml`, puts every Event 29 at level 3.
`128101-MITRE_TECHNIQUES_FROM_SYSMON_EVENT29.xml` then names and levels it by the RuleName that the SOCFortress
Sysmon configuration gives it. These rules match the exact RuleName strings, so a renamed filter in the
configuration falls back to the parent's level 3.

| Rule | Level | RuleName (`technique_name=`) |
|---|---|---|
| 128101 | 12 | Executable Written to Startup Folder |
| 128102 | 10 | Executable Written over Admin Share (`System` writing into `C:\Windows` over SMB) |
| 128103 | 12 | Executable Written with Double File Extension |
| 128104 | 12 | Executable Written by Office Application |
| 128105 | 12 | Executable Written by Windows Script Host |
| 128106 | 10 | Executable Written by System Binary Proxy |
| 128107 | 10 | Executable Written by WMI |
| 128108 | 10 | Executable Written by Download Utility |
| 128109 | 3 | Executable Written by PowerShell |
| 128110 | 3 | Executable Written by Windows Command Shell |
| 128111 | 10 | Executable Written to Staging Folder |
| 128112 | 3 | Executable Downloaded by Browser |
| 128113 | 3 | Executable Written to Downloads Folder |
| 128114 | 10 | PowerShell or cmd writing into one of the staging folders |

The configuration names an event after the first filter it matches, and it checks the writer before the staging
folders. A PowerShell or cmd write into `C:\Users\Public` therefore carries the PowerShell or cmd name, and 128114
raises it to the staging folder's level 10. Its folder list is the configuration's staging-folder list: keep the
two in step.

## Sysmon sensor health rules (200600-200699)

`sysmon_sensor_health_rules.xml` alerts when the Sysmon sensor itself stops working. Before these rules,
these cases were silent or only raised a generic level-5 event:

| Rules | What they cover |
|---|---|
| 200600-200601 | Sysmon service crashed or stopped (SCM 7031/7034/7036) |
| 200610-200612 | Sysmon EID 255: fatal errors and driver-queue drops (rate-limited) |
| 200620-200621 | Sysmon config changed (EID 16, with the config hash) and service stopped (EID 4) |
| 200630-200666 | Output of the Sysmon watchdog wodle: restarted, restart failed, missing, stale, heartbeat, recovered and suppressed repeats |
| 200640-200641 | Failures of the daily Sysmon config reload (children of 200070) |
| 200650-200651 | PowerShell's own `__PSScriptPolicyTest_*` probe files are suppressed (they caused about one level-9 alert per PowerShell launch as SYSTEM), and a level-12 alert fires if anything ever executes such a file |
| 200665 | The watchdog's own one-time `sc.exe` calls, relabelled to level 3 |

**Do not rename this file.** Wazuh loads `etc/rules` in name order, and these rules were tested loading
after every numbered SOCFortress file. Some of them attach to rules from those files: the `if_group`
children of the EID 1 rules, and the children of 200070.

The endpoint side is **not** installed by `wazuh_socfortress_rules.sh`. That is a watchdog script and the
config-reload script in each Windows agent group's shared folder, plus two `<wodle name="command">`
blocks in that group's `agent.conf`. Load these rules on the master first, then push the endpoint pieces;
in the other order, first-run results are lost. In a cluster, update the master only, then run
`PUT /cluster/restart`.

> `wazuh_socfortress_rules.sh` moves **every** `.xml` in this repository into `/var/ossec/etc/rules/`.
> Never commit a non-rule `.xml` here (an `agent.conf` snippet, a Sysmon config, test fixtures): the
> manager would try to load it as a rules file and analysisd would fail to start.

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
<!-- https://www.markdownguide.org/basic-syntax/#reference-style-links -->
[contributors-shield]: https://img.shields.io/github/contributors/socfortress/Wazuh-Rules
[contributors-url]: https://github.com/socfortress/Wazuh-Rules/graphs/contributors
[forks-shield]: https://img.shields.io/github/forks/socfortress/Wazuh-Rules
[forks-url]: https://github.com/socfortress/Wazuh-Rules/network/members
[stars-shield]: https://img.shields.io/github/stars/socfortress/Wazuh-Rules
[stars-url]: https://github.com/socfortress/Wazuh-Rules/stargazers
[issues-shield]: https://img.shields.io/github/issues/othneildrew/Best-README-Template.svg?style=for-the-badge
[issues-url]: https://github.com/othneildrew/Best-README-Template/issues
[license-shield]: https://img.shields.io/badge/Help%20Desk-Help%20Desk-blue
[license-url]: https://servicedesk.socfortress.co/help/2979687893
[linkedin-shield]: https://img.shields.io/badge/Visit%20Us-www.socfortress.co-orange
[linkedin-url]: https://www.socfortress.co/
[fsecure-shield]: https://img.shields.io/badge/F--Secure-Check%20Them%20Out-blue
[fsecure-url]: https://www.f-secure.com/no/business/solutions/elements-endpoint-protection/computer

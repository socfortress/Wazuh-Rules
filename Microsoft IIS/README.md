[<img src="../images/logo_orange.svg" align="right" width="100" height="100" />](https://www.socfortress.co/)

# Microsoft IIS [![Awesome](https://img.shields.io/badge/SOCFortress-Worlds%20First%20Free%20Cloud%20SOC-orange)](https://www.socfortress.co/trial.html)
> Detections for attacks on Microsoft IIS and ASP.NET servers, from the IIS access log, Sysmon and the Windows event logs. The first set covers NemesIIS (CVE-2026-142748).

[![MIT License][license-shield]][license-url]
[![LinkedIn][linkedin-shield]][linkedin-url]
[![your-own-soc-free-for-life-tier](https://img.shields.io/badge/Get%20Started-FREE%20FOR%20LIFE%20TIER-orange)](https://www.socfortress.co/trial.html)

| File | Rules |
|---|---|
| `204000-iis_nemesiis.xml` | 27 rules in 204000-204099: NemesIIS exploitation and what attackers did on the servers afterwards |

Levels: 14 is exploitation or a named campaign; 13 is strong attack behaviour; 12 is attack behaviour that an
administrator or an application may also show. Rules below 12 give context, or need a check by the analyst (the
description says which check).

## NemesIIS (CVE-2026-142748)

A pre-authentication remote code execution in ASP.NET on the .NET Framework (CVSS 9.8). One GET request whose path
climbs out of the web root with `/.../` segments into the ASP.NET administration pages in the Windows folder makes
the server compile and run VB.NET code as the application pool. Searchlight Cyber, who reported it, reproduced it on
a default IIS site with ASP.NET turned on. ASP.NET Core and .NET 5 and later are not affected.

Microsoft fixed it on 2026-12-08 in the .NET Framework security update. Exploitation started on 2026-12-09, the day
CISA added it to the Known Exploited Vulnerabilities catalog, and reached thousands of servers within a day.
Attackers ran discovery commands, wrote web shells, read the ASP.NET machine keys, asked the cloud metadata service
for credentials, and installed miners and remote access tools.

| Rules | Level | What they detect |
|---|---|---|
| 204000, 204001, 204002 | 12-14 | IIS access log: requests for the ASP.NET administration pages in the Windows folder (WinSxS or the Framework folder's `ASP.NETWebAdminFiles`), and requests that climb out of the web root with `/.../` segments. A 200 or 500 answer to an exploit request is level 14: the code may have run |
| 204010, 204011 | 10, 14 | The IIS worker (`w3wp.exe`) starting the VB.NET compiler, which is how the exploit runs its code and also what a VB.NET site does when it compiles a page (level 10); and the same worker starting a shell or a discovery tool within two minutes of compiling (level 14) |
| 204012, 204013, 204014 | 12-13 | The IIS worker starting discovery tools (`whoami`, `ipconfig`, `net`, `tasklist` and others) or a shell or system tool, and discovery tools running as an application pool identity (`IIS APPPOOL\<pool>`), started by a shell the worker started |
| 204015, 204016 | 14 | The web server asking the cloud metadata service for credentials or tokens (AWS, Azure managed identities, Google Cloud) |
| 204017, 204018, 204019 | 12-14 | Command lines reading the ASP.NET machine keys (`machineKey`, `AutoGenKeys`): from the IIS worker or an application pool identity (level 14), or from anyone else, such as an administrator rotating them (level 12) |
| 204030, 204031, 204032, 204033 | 12-14 | Web shells: the file names of the December 2026 waves (level 14), the IIS worker writing a page or handler, a shell or download tool writing a page into a web folder, and the IIS worker writing a program or script into Temp, ProgramData, Public or a Startup folder |
| 204050 | 13 | The IIS worker opening a file of the ASP.NET administration pages (Security 4663): an exploit request reached the file system |
| 204055 | 12 | An ASP.NET error event in the Application log for a request into the administration pages: an exploit attempt that reached ASP.NET, visible without the IIS log |
| 204056, 204057 | 10, 12 | ViewState that fails verification (ASP.NET event 1316), one (level 10) or five within five minutes on one server (level 12): forged ViewState sent with a wrong or stolen machine key |
| 204020, 204021, 204034, 204040, 204051, 204052 | 14 | Campaign: `C:\ProgramData\winsvc.exe` and the WinComponent, WinUpdate and WinWatchdog tasks that run it, a miner started as `C:\Windows\Temp\svchost.exe`, a Defender exclusion for `C:\ProgramData\netsvc`, `MicrosoftEdgeUpdateTask` followed by four hexadecimal characters, `MicrosoftEdgeUpdate.cmd` in a Startup folder, and the TDGate tunnelling agent's pool on Cloudflare Workers |

### What to do

1. Install the 2026-12-08 .NET Framework security update and restart the server. On most Windows versions this update
   is separate from the Windows cumulative update, and the server stays vulnerable until it restarts. Windows Server
   2012 and 2012 R2 are reported vulnerable and get no fix: take them off the internet.
2. Install the December Windows cumulative update too. It fixes iis2bleed (CVE-2026-145705), a separate HTTP.sys flaw
   that can leak `web.config`, machine keys included, to an unauthenticated attacker. These rules do not detect it.
3. On every server that was reachable and unpatched after 2026-12-08, rotate the ASP.NET machine keys (explicit
   keys in `web.config` and the auto-generated ones) and the secrets in `web.config`. A stolen key keeps working
   after the patch: it lets the attacker forge ViewState and run code again. 204019 and 204056 fire during a
   rotation; that is expected.
4. Look back to 2026-12-08: IIS logs for 204000-204002, then the process, file and task rules on the servers that
   answered 200 or 500.

## Requirements

### IIS access log (204000-204002)

Collect each site's log in the agent's `ossec.conf` (`W3SVC1` is the site with ID 1; add a block per site):

```xml
<localfile>
  <location>C:\inetpub\logs\LogFiles\W3SVC1\u_ex*.log</location>
  <log_format>iis</log_format>
</localfile>
```

Wazuh's stock decoders read IIS's default W3C fields, and the W3C and NCSA layouts with other fields. 204000 and
204002 match the whole request line, so they do not depend on the field order; 204001 needs the status code that
the decoder reads. IIS writes its log to disk about once a minute.

### Windows agents

Collect the Sysmon channel (the default configuration collects Application, Security and System):

```xml
<localfile>
  <location>Microsoft-Windows-Sysmon/Operational</location>
  <log_format>eventchannel</log_format>
</localfile>
```

The ASP.NET events (204055-204057) come from the Application log with ASP.NET's default health monitoring; they
need no setting.

| Setting | Event | Rules |
|---|---|---|
| Object Access: Other Object Access Events | 4698 | 204051, 204052 |
| Object Access: File System (Success), an audit entry on the ASP.NET administration pages, and 4663 let through the agent's Security query (below) | 4663 | 204050 |

For 204050, add an audit entry (Everyone, Success, List folder / read data, this folder, subfolders and files;
Properties > Security > Advanced > Auditing) to the `*aspnet_webadmin*` folders under `C:\Windows\WinSxS` and to
`ASP.NETWebAdminFiles` under `C:\Windows\Microsoft.NET\Framework\v4.0.30319` and
`C:\Windows\Microsoft.NET\Framework64\v4.0.30319`, and turn on File System auditing:

```
auditpol /set /subcategory:"File System" /success:enable
```

The agent's default Security query drops 4663 (`EventID != 4663`). Take that condition out of the query in the
agent's `ossec.conf`. With the audit entry only on these folders, the extra volume is small.

### Sysmon

Most Sysmon configurations log every process start (Event 1) and DNS query (Event 22), but not the file creations
these rules need. Add this rule group to your configuration's `<EventFiltering>` (schema 4.22 or later), or copy
its lines into your own include rules:

```xml
<RuleGroup name="NemesIIS files" groupRelation="or">
  <FileCreate onmatch="include">
    <TargetFilename condition="contains">\_vti_</TargetFilename>
    <TargetFilename condition="end with">\ProgramData\winsvc.exe</TargetFilename>
    <TargetFilename condition="contains">\ProgramData\netsvc\</TargetFilename>
    <TargetFilename condition="end with">\Windows\Temp\svchost.exe</TargetFilename>
    <TargetFilename condition="begin with">C:\Windows\Temp\o_</TargetFilename>
    <TargetFilename condition="contains">\EdgeComponentStaging\</TargetFilename>
    <TargetFilename condition="contains">\Start Menu\Programs\Startup\</TargetFilename>
    <Rule groupRelation="and">
      <Image condition="end with">\w3wp.exe</Image>
      <TargetFilename condition="end with any">.aspx;.ashx;.asmx;.asax;.ascx;.asp;.cshtml;.vbhtml;.svc;.soap;.rem;.exe;.scr;.ps1;.bat;.cmd;.vbs;.vbe;.hta;.b64</TargetFilename>
    </Rule>
    <Rule groupRelation="and">
      <Image condition="end with any">\cmd.exe;\powershell.exe;\pwsh.exe;\certutil.exe;\bitsadmin.exe;\curl.exe</Image>
      <TargetFilename condition="contains any">\inetpub\;\wwwroot\;\aspnet_client\</TargetFilename>
    </Rule>
  </FileCreate>
</RuleGroup>
```

## Campaign rules

Rules in the `nemesiis_campaign` group match file, task and domain names from the exploitation waves of December
2026. They go stale. Review them by 2027-06-01 and remove those whose campaign is over. The other rules match the
exploit and web shell behaviour, and do not depend on one campaign.

## Notes

A Sysmon process creation event names the program started and its parent, not the grandparent. Programs started by
a web shell, or by the exploit's code, run as the application pool's identity, so 204014, 204015 and 204018 match
that user (`IIS APPPOOL\<pool>`). A pool that runs as another account is covered by the rules on the IIS worker as
the parent (204012, 204013, 204016, 204017).

204011 looks back for the 204010 event of the same IIS worker (parent process GUID). wazuh-analysisd matches events
on several threads, so when the two events reach the manager in the same burst, the shell can be matched before the
compile is stored. The shell then stays on 204012 or 204013 (level 13 or 12) instead of 204011.

The rule order (`<if_sid>` lists) follows the [Endpoint Threats](../Endpoint%20Threats/README.md#rule-order) rules:
[`tests/rule_parents.py`](../tests/rule_parents.py) writes the lists. Run it again after a Wazuh upgrade:

```sh
python3 -I tests/rule_parents.py --stock /tmp/stock-rules --write "Microsoft IIS/204000-iis_nemesiis.xml"
```

## Tests

See [`tests/`](../tests/README.md): the `nemesiis_iis`, `nemesiis_host` and `nemesiis_sequence` phases.

## Sources

- Searchlight Cyber, [NemesIIS: Pre-Authentication Remote Code Execution in Microsoft IIS and ASP.NET Framework](https://www.slcyber.io/research/nemesiis)
- watchTowr, [NemesIIS (CVE-2026-142748)](https://watchtowr.com/intelligence/nemesiis-microsoft-iis-remote-code-execution-cve-2026-142748/)
- Huntress, [Exploitation of NemesIIS Targets IIS Servers Running ASP.NET](https://www.huntress.com/blog/nemesiis-exploitation-iis-aspnet)
- Field Effect, [Mass exploitation of NemesIIS against IIS servers](https://fieldeffect.com/blog/mass-exploitation-nemesiis-cve-2026-142748)
- Palo Alto Networks Unit 42, [NemesIIS: Critical Unauthenticated Vulnerability in Microsoft IIS ASP.NET Actively Exploited](https://unit42.paloaltonetworks.com/nemesiis-cve-2026-142748/)
- CrowdStrike, [CrowdStrike Responds to Mass Opportunistic Exploitation of NemesIIS](https://www.crowdstrike.com/en-us/blog/crowdstrike-responds-to-exploitation-nemesiis/)
- Tenable, [NemesIIS (CVE-2026-142748) FAQ](https://www.tenable.com/blog/cve-2026-142748-nemesiis-faq-remote-code-execution-in-microsoft-iis-asp-net-framework)
- Qualys, [How to fix NemesIIS: patch, restart, hunt](https://blog.qualys.com/vulnerabilities-threat-research/2026/12/09/nemesiis-cve-2026-142748-find-and-fix-exploited-asp-net-servers-now)
- Arctic Wolf, [NemesIIS (CVE-2026-142748) Exploited Within Hours of Disclosure](https://arcticwolf.com/resources/blog/nemesiis-cve-2026-142748-unauthenticated-remote-code-execution-in-asp-net-on-net-framework-exploited/)
- Cisco Talos, [CVE-2026-142748 (NemesIIS) and CVE-2026-145705 (IIS2Bleed)](https://blog.talosintelligence.com/cve-2026-142748-nemesiis-exploitation/)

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

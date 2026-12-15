[<img src="../images/logo_orange.svg" align="right" width="100" height="100" />](https://www.socfortress.co/)

# Endpoint Threats [![Awesome](https://img.shields.io/badge/SOCFortress-Worlds%20First%20Free%20Cloud%20SOC-orange)](https://www.socfortress.co/trial.html)
> Detections for attacker techniques, exploited server software and named malware or supply-chain campaigns on Windows and Linux endpoints, from Sysmon, the Windows event logs and auditd.

[![MIT License][license-shield]][license-url]
[![LinkedIn][linkedin-shield]][linkedin-url]
[![your-own-soc-free-for-life-tier](https://img.shields.io/badge/Get%20Started-FREE%20FOR%20LIFE%20TIER-orange)](https://www.socfortress.co/trial.html)

| File | Rules |
|---|---|
| `203000-endpoint_threats_windows.xml` | 175 rules in 203000-203299: Sysmon and the Windows Security, System, Application and PowerShell logs |
| `203300-endpoint_threats_linux.xml` | 9 rules in 203300-203399: auditd process starts |

Levels: 14 is named malware, a campaign or exploitation; 13 is strong attack behaviour; 12 is attack behaviour that
an administrator may also show. Rules below 12 give context, or need a check by the analyst (the description
says which check).

## Windows rules (203000-203299)

### Process starts (Sysmon Event 1)

| Rules | Level | What they detect |
|---|---|---|
| 203000, 203014, 203015, 203018, 203019 | 14 | Supply-chain and tool campaigns: the LiteLLM package payload, the Doppelganger credential dumper, and Shai-Hulud registering a GitHub runner and creating its branch |
| 203017, 203021, 203233, 203234 | 13-14 | Exploited servers starting programs: WSUS (CVE-2025-59287), SharePoint (ToolShell) and the Office Equation Editor (CVE-2017-11882) |
| 203001, 203016, 203020, 203232 | 13 | Lures that get the user to run a command: ClickFix (from the browser), FileFix (from the Explorer address bar), a browser restarted onto a page, and a shortcut whose command is padded with spaces |
| 203005, 203006, 203007, 203026 | 12-14 | UAC bypass: elevated COM objects (CMSTPLUA, ColorDataProxy), CMSTP profiles and the Private Character Editor |
| 203039, 203040, 203206, 203207, 203231, 203235, 203241, 203246 | 12-14 | Proxy execution: rundll32 running JavaScript or VBScript, DLLs with random-number names, shell32, pcwutl or zipfldr used as launchers, files that are not DLLs, SyncAppvPublishingServer, and `wscript //e:vbscript` |
| 203009, 203010, 203011, 203012, 203024, 203025, 203027, 203029 | 13 | Downloads and hidden commands: command names split by empty quotes, curl piped into a shell, curl to Telegram bots, PowerShell downloading into a Startup folder or from a bare IP address, bitsadmin started from encoded PowerShell, and base64-hidden Python |
| 203002, 203030, 203031, 203033, 203189, 203213, 203214, 203248 | 12-13 | Script interpreters in user folders: renamed AutoIt, compiled Python scripts, Python started by MSBuild or by hidden PowerShell, and randomly named Node.js scripts |
| 203182, 203183, 203184, 203185 | 13 | Trojanised PuTTY starting rundll32, and malicious browser extensions starting programs or encoded code through cmd |
| 203004, 203032, 203225 | 13 | Active Directory attacks: BloodHound collectors, Impacket-style tools and PrinterBug coercion |
| 203034, 203229, 203230 | 13-14 | Ransomware preparation: PsExec pushing an encryptor, and a remote access tool or a shell deleting backups or switching Defender off |
| 203035, 203208, 203212, 203245 | 13-14 | Credential theft: registry keys with saved passwords exported, Veeam's stored credentials read, and the Active Directory database copied with wbadmin or a shadow copy |
| 203036, 203037, 203038, 203210, 203211, 203223, 203224, 203242 | 13 | Masquerading: browser notification helpers, Windows cloud notifications, Vulkan and Windows Error Reporting programs running from the wrong place or under another name, renamed PowerShell, and fake RVTools |
| 203013, 203022, 203215, 203217, 203218, 203220, 203249 | 12-13 | Security tools switched off: Dev Drive without antivirus filtering, a security component unregistered, Defender's menu entry removed, Defender settings or protection switched off, Defender uninstalled, and a signed Kaspersky program abused |
| 203003, 203008, 203028, 203041, 203200, 203202, 203203, 203204, 203205, 203227, 203239, 203240, 203243, 203247, 203250, 203254 | 12-14 | Other behaviour: programs in `C:\Users\Public\Music`, VBScript staged from Explorer, code hidden in a task description, encoded PowerShell in a task, injected Windows Error Reporting or rundll32, a service that adds an administrator, a payload hidden in a font file, the VMware VMCI device disabled, silent remote access tool installs, WebDAV exploits (CVE-2025-33053), process hollowing, tasks that clear logs, XOR-obfuscated commands, and loaders that decrypt a data file |

### Other Sysmon events

| Rules | Level | What they detect |
|---|---|---|
| 203050, 203051, 203186 | 13 | DNS (Event 22): bitsadmin looking up a file-sharing site, Monero mining pools, and the Calendaromatic malware |
| 203055 | 13 | Pipe (Event 17): the routing service pipe `\ROUTER` created, a privilege escalation trick |
| 203060, 203061, 203062, 203180, 203237, 203238 | 13-14 | Registry (Event 13): known malware autostart entries, and encoded PowerShell set to start automatically |
| 203110, 203111, 203112, 203113, 203114, 203222, 203226 | 12-14 | Registry (Event 13): DLL injection protection of Adobe's browser, AMSI, Office macro protection, the RDP bus device link, TypeLib COM hijacks, Defender's event tracing and the Windows Recall policy changed |
| 203100, 203101, 203102, 203103, 203104 | 12-14 | Files (Event 11): FunkSec encrypted files, curl writing a DLL, the domain backup key exported, the Doppelganger tool, and Shai-Hulud files |
| 203105, 203106, 203108 | 14 | Files (Event 11): web shells in SharePoint's LAYOUTS folder (CVE-2025-53770) and in SAP NetWeaver's public folder (CVE-2025-31324) |
| 203107, 203252 | 13 | Files (Event 11): files in a fake Windows folder with a space in its name (UAC bypass), and Defender DLLs written outside Defender's folders (side-loading) |
| 203228 | 14 | Streams (Event 15): WinRAR writing a stream with a path that leaves the folder (CVE-2025-8088) |
| 203120, 203121 | 10, 13 | Network (Event 3): Windows Error Reporting connecting out. On port 443 this is usually a crash report (level 10); on any other port it is code injected into it |
| 203125, 203201, 203181 | 13-14 | Image loads (Event 7): libcef.dll side-loading, PowerShell loading Veeam's library, and code signed with a certificate known from malware campaigns |
| 203187 | 12 | Process access (Event 10): a program in a user folder opening dllhost (check whether it is signed) |
| 203255 | 14 | Driver load (Event 6): the YDArk rootkit driver |

### Windows event logs

| Rules | Level | What they detect |
|---|---|---|
| 203130-203139 | 12-14 | Scheduled tasks registered (4698): FunkSec, AceLauncher, PDFast and TVInstallRestore tasks, an encryptor, a .NET DLL loaded into memory, Node.js in a hidden window or from a user folder, and known malware DLLs |
| 203140-203144 | 12-14 | Programs started by a scheduled task (Sysmon 1): the same malware, encryptors, .NET DLLs loaded into memory and Node.js |
| 203188, 203244 | 13-14 | Scheduled tasks created on the command line (Sysmon 1): by PuTTY, and to dump credentials to a file |
| 203150 | 14 | The Sliver attack framework's service installed (7045) |
| 203151 | 13 | A computer account renamed so that it no longer ends with `$` (4781) |
| 203152 | 13 | The right to set up delegation (SeEnableDelegationPrivilege) granted (4704) |
| 203153 | 12 | A domain controller allowed a vulnerable Netlogon secure channel (5829, Zerologon exposure) |
| 203154 | 13 | A remote command pipe (`-stdin`, `-stdout`, `-stderr`) opened over IPC$ by a remote execution tool other than PsExec (5145) |
| 203155 | 13 | The Windows firewall blocking a security agent (Defender for Endpoint, CrowdStrike, Elastic and others) from the network (5157) |
| 203156 | 14 | A copy of the Active Directory database opened in a user or temporary folder (ESENT 325/327) |
| 203160-203164 | 12-13 | SQL Server Audit (33205): a login added to sysadmin, a database dropped, the audit switched off, a procedure set to run at startup, and xp_cmdshell |
| 203165-203168, 203170-203179, 203209, 203216, 203219, 203221, 203251 | 12-14 | PowerShell (Sysmon 1 and script block 4104): Remote Desktop history cleared, XOR-encoded payloads, security features patched in memory, SharePoint web shells, PowerUpSQL, obfuscated strings, reverse shells, TypeLib COM hijacks, Veeam credentials read, Defender switched off or uninstalled, and the Doppelganger tool |

### Approximations

Some detections depend on something that one Windows event does not show: the grandparent of a process, the signer
of a program that starts, or whether a program that opens another one is signed. Rules 203180-203189 match what
the event does show, and each comment in the file says what is left out. Three of them are broad without the
missing part, so they alert at level 8 and the description names the check:

| Rules | Level | What they detect |
|---|---|---|
| 203190, 203192 | 8 | Discovery commands, or accounts and group members added, from a shell. The detection is remote support software (BeyondTrust) starting that shell, but the event does not name the grandparent. Check what started the shell |
| 203191 | 8 | A program in a user folder set to start at logon. The detection is a renamed script interpreter, but a registry event does not carry the writer's original file name. Check what the program is |

## Linux rules (203300-203399)

| Rules | Level | What they detect |
|---|---|---|
| 203300, 203301 | 14 | Supply-chain campaigns: the LiteLLM package payload, and curl sending data to the fake Aqua Security server of the trivy-action compromise |
| 203302, 203303, 203304 | 14 | The Shai-Hulud worm: its GitHub runner, its git branch and its loader scripts |
| 203305 | 13 | A Ruby reverse shell |
| 203306 | 14 | A program run from a PID or lock file name under `/run` |
| 203307 | 13 | tee writing the same content into several PHP files (a web shell planted) |
| 203308 | 13 | A remote access tool installed silently for an anonymous mailbox or a bare IP address |

## Requirements

### Windows agents

Collect these channels in the agent's `ossec.conf` (the default configuration collects Application, Security
and System):

```xml
<localfile>
  <location>Microsoft-Windows-Sysmon/Operational</location>
  <log_format>eventchannel</log_format>
</localfile>
<localfile>
  <location>Microsoft-Windows-PowerShell/Operational</location>
  <log_format>eventchannel</log_format>
</localfile>
```

Turn on these audit settings (Group Policy, Advanced Audit Policy Configuration) where you want the rules that use them:

| Setting | Event | Rules |
|---|---|---|
| Object Access: Other Object Access Events | 4698 | 203130-203139 |
| Policy Change: Authorization Policy Change | 4704 | 203152 |
| Account Management: User Account Management | 4781 | 203151 |
| Object Access: Detailed File Share | 5145 | 203154 |
| Object Access: Filtering Platform Connection (Failure) | 5157 | 203155 |
| PowerShell Script Block Logging (Administrative Templates > Windows Components > Windows PowerShell) | 4104 | 203170-203179, 203209, 203216, 203219, 203221, 203251 |
| A SQL Server Audit with `TO APPLICATION_LOG`, auditing server role changes, database drops, audit changes and EXECUTE | 33205 | 203160-203164 |

The System log carries 7045 (203150) and the Netlogon 5829 events (203153, on domain controllers). The Application
log carries the ESENT 325 and 327 events (203156).

### Sysmon

Most Sysmon configurations log every process start (Event 1) and DNS query (Event 22), but leave out many of the
file, registry, network, stream, image load, process access and driver load events these rules need. Add these rule
groups to your configuration's `<EventFiltering>` (schema 4.22 or later), or copy their lines into your own include
rules:

```xml
<RuleGroup name="Endpoint Threats files" groupRelation="or">
  <FileCreate onmatch="include">
    <TargetFilename condition="end with">.funksec</TargetFilename>
    <TargetFilename condition="contains">ntds_capi</TargetFilename>
    <TargetFilename condition="end with">\Doppelganger.exe</TargetFilename>
    <TargetFilename condition="end with">\shai-hulud-workflow.yml</TargetFilename>
    <TargetFilename condition="end with">\.github\workflows\discussion.yaml</TargetFilename>
    <TargetFilename condition="end with">\bun_environment.js</TargetFilename>
    <TargetFilename condition="end with">\setup_bun.js</TargetFilename>
    <TargetFilename condition="contains">\TEMPLATE\LAYOUTS\</TargetFilename>
    <TargetFilename condition="begin with">C:\Windows \</TargetFilename>
    <TargetFilename condition="contains">\irj\servlet_jsp\irj\root\</TargetFilename>
    <TargetFilename condition="end with">\mpclient.dll</TargetFilename>
    <TargetFilename condition="end with">\mpsvc.dll</TargetFilename>
    <Rule groupRelation="and">
      <Image condition="end with">\curl.exe</Image>
      <TargetFilename condition="end with">.dll</TargetFilename>
    </Rule>
  </FileCreate>
</RuleGroup>
<RuleGroup name="Endpoint Threats registry" groupRelation="or">
  <RegistryEvent onmatch="include">
    <TargetObject condition="contains">\CurrentVersion\Run</TargetObject>
    <TargetObject condition="contains">\Active Setup\Installed Components\</TargetObject>
    <TargetObject condition="contains">\ConvertMateTask\</TargetObject>
    <TargetObject condition="end with">\bBlockDllInjection</TargetObject>
    <TargetObject condition="end with">\Windows Script\Settings\AmsiEnable</TargetObject>
    <TargetObject condition="end with">\AccessVBOM</TargetObject>
    <TargetObject condition="end with">\VbaWarnings</TargetObject>
    <TargetObject condition="contains">#ROOT#RDPBUS#</TargetObject>
    <TargetObject condition="contains">\Control\WMI\Autologger\DefenderApiLogger\</TargetObject>
    <TargetObject condition="contains">\Control\WMI\Autologger\DefenderAuditLogger\</TargetObject>
    <TargetObject condition="end with">\WindowsAI\DisableAIDataAnalysis</TargetObject>
    <Rule groupRelation="and">
      <TargetObject condition="contains">\Classes\TypeLib\</TargetObject>
      <Details condition="contains">script:</Details>
    </Rule>
  </RegistryEvent>
</RuleGroup>
<RuleGroup name="Endpoint Threats network" groupRelation="or">
  <NetworkConnect onmatch="include">
    <Image condition="end with">\wermgr.exe</Image>
    <Image condition="end with">\WerFault.exe</Image>
  </NetworkConnect>
</RuleGroup>
<RuleGroup name="Endpoint Threats image loads" groupRelation="or">
  <ImageLoad onmatch="include">
    <ImageLoaded condition="end with">\libcef.dll</ImageLoaded>
    <ImageLoaded condition="end with">\Veeam.Backup.Common.dll</ImageLoaded>
    <Signature condition="is any">UTILITY ACCESS (SMC-PRIVATE) LIMITED;KHOKHER ENTERPRISES LLC;HUDDA FOODS (SMC-PRIVATE) LIMITED;Arsalan Khan;Naresh Singh;KRZADROPSHIP PRIVATE LIMITED;IBRAHIM MANNAN LLC;SHINE YOUR GUTS (SMC-PRIVATE) LIMITED;SEELIV (SMC-PRIVATE) LIMITED;SHAHEEN FAIZ</Signature>
  </ImageLoad>
</RuleGroup>
<RuleGroup name="Endpoint Threats process access" groupRelation="or">
  <ProcessAccess onmatch="include">
    <Rule groupRelation="and">
      <TargetImage condition="end with">\dllhost.exe</TargetImage>
      <SourceImage condition="contains any">\AppData\;\Users\Public\;\Downloads\;C:\ProgramData\</SourceImage>
    </Rule>
  </ProcessAccess>
</RuleGroup>
<RuleGroup name="Endpoint Threats streams" groupRelation="or">
  <FileCreateStreamHash onmatch="include">
    <Image condition="end with">\WinRAR.exe</Image>
    <Image condition="end with">\Rar.exe</Image>
  </FileCreateStreamHash>
</RuleGroup>
<RuleGroup name="Endpoint Threats drivers" groupRelation="or">
  <DriverLoad onmatch="include">
    <ImageLoaded condition="contains">\ydark</ImageLoaded>
  </DriverLoad>
</RuleGroup>
<RuleGroup name="Endpoint Threats pipes" groupRelation="or">
  <PipeEvent onmatch="include">
    <PipeName condition="is">\ROUTER</PipeName>
  </PipeEvent>
</RuleGroup>
```

### Linux agents

The Linux rules need the [SOCFortress auditd decoders and rules](../Auditd), with the stock auditd decoders and
rules excluded in the manager's `<ruleset>` as that folder's README shows, and an auditd rule that logs every
program start, for example in `/etc/audit/rules.d/exec.rules`:

```
-a always,exit -F arch=b64 -S execve -k exec
-a always,exit -F arch=b32 -S execve -k exec
```

The agent reads `/var/log/audit/audit.log` one line at a time (`log_format` syslog), so each record arrives on its
own: the arguments in the EXECVE record (200111) and the executable in the SYSCALL record (200110). auditd writes
an argument that holds a space, a quote or a control character as hex, so each string is matched as plain text or
as hex. auditd has no parent command line or file hash, so the Linux rules check less than their Windows
counterparts.

## Campaign rules

Rules in the `endpoint_threats_campaign` group match one campaign's names, strings or certificates (LiteLLM,
trivy-action, Shai-Hulud, Doppelganger, FunkSec, AceLauncher, PDFast, PDF Editor, Calendaromatic, and others).
They go stale. Review them by 2027-06-01 and remove those whose campaign is over.

## Rule order

Among the children of a rule, `wazuh-analysisd` tries the level-0 children first, then the others from the highest
level down, and stops at the first that matches. So the stock level-0 rules that take ordinary process starts
(92025 reg.exe, 92028 PowerShell running a script, 92042 netsh, 92069 anything WMI starts, and others), and the
SOCFortress exclusions that lower stock rules, would take some of these events first and end them at a lower level.
Each rule therefore also lists those rules in its `<if_sid>`.

[`tests/rule_parents.py`](../tests/rule_parents.py) writes those lists from the stock ruleset and this repository.
Run it again after a Wazuh upgrade, or after a change to a rule that shares a parent with these:

```sh
docker create --name stock wazuh/wazuh-manager:4.14.11
docker cp stock:/var/ossec/ruleset/rules /tmp/stock-rules && docker rm stock
python3 -I tests/rule_parents.py --stock /tmp/stock-rules --write "Endpoint Threats/203000-endpoint_threats_windows.xml"
```

## Notes

The eventchannel decoder passes paths with doubled backslashes and quotes as `\"`, and does not unescape XML
entities: `&`, `<` and `>` arrive as `&amp;`, `&lt;` and `&gt;`. The rules match those forms.

A Sysmon process creation event names the program started and its parent, not the grandparent. A display name is
Sysmon's description field, and a publisher is approximated by the company field, not the signer.

## Tests

See [`tests/`](../tests/README.md).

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

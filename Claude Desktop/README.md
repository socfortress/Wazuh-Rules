[<img src="../images/logo_orange.svg" align="right" width="100" height="100" />](https://www.socfortress.co/)

# Claude Desktop [![Awesome](https://img.shields.io/badge/SOCFortress-Worlds%20First%20Free%20Cloud%20SOC-orange)](https://www.socfortress.co/trial.html)
> Detections for Anthropic's Claude Desktop, an AI agent on Windows endpoints: shadow AI, MCP configuration tampering, and the agent or its MCP servers doing things an assistant should not.

[![MIT License][license-shield]][license-url]
[![LinkedIn][linkedin-shield]][linkedin-url]
[![your-own-soc-free-for-life-tier](https://img.shields.io/badge/Get%20Started-FREE%20FOR%20LIFE%20TIER-orange)](https://www.socfortress.co/trial.html)

## Rules (202700-202799)

Needs Sysmon on the endpoint (Events 1, 10, 11 and 13) and the System channel (7045).

| Rule | Level | What it detects |
|---|---|---|
| 202701 | 12 | Claude Desktop installed: its LocalSystem service `Claude` (cowork-svc.exe) created. Lower it to 5 where Claude Desktop is allowed |
| 202702 | 13 | A service named `Claude` or `CoworkVMService` installed from any other path (masquerading) |
| 202703 | 12 | `claude_desktop_config.json` written by anything but Claude Desktop: whoever writes it decides which programs the agent starts |
| 202704 | 12 | Claude Desktop started a shell or living-off-the-land binary (cmd, PowerShell, certutil, reg, schtasks, ...) |
| 202707, 202715 | 13 | A discovery or credential command (whoami, net user, nltest, reg save HKLM\SAM, vssadmin, mimikatz, ...) from Claude Desktop or one of its MCP servers |
| 202708, 202709 | 12 | Claude Desktop wrote a program or script outside its own folders |
| 202710, 202712, 202713 | 12 | Persistence set by the agent: Run keys, services, Winlogon, Image File Execution Options |
| 202711 | 14 | Claude Desktop opened LSASS |
| 202705, 202706 | 5 | An MCP server started (through `cmd /c npx ...` or directly): inventory |
| 202714 | 5 | The agent ran a shell command (its launcher does not log the command text) |
| 202700, 202716, 202717 | 3 | Noise: the app saving its own settings and skills, npx unpacking packages, the agent checking for a shell |

Seen on a Windows 11 test host (Claude Desktop 6.28899.6.0, Microsoft Store package): the app
installs the `Claude` service (cowork-svc.exe, LocalSystem, automatic start), adds two outbound
firewall rules, and writes about 35 settings files in its first 3 minutes under
`AppData\Local\Claude-Data`, each a stock level-6 alert (92200) without 202700.

Sysmon logs file creation, not in-place writes, so an edit of `claude_desktop_config.json` that
creates no file is not seen by 202703.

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

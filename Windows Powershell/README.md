[<img src="../images/logo_orange.svg" align="right" width="100" height="100" />](https://www.socfortress.co/)

# Powershell Rules [![Awesome](https://img.shields.io/badge/SOCFortress-Worlds%20First%20Free%20Cloud%20SOC-orange)](https://www.socfortress.co/trial.html)
> Capture malicious/suspicious Powershell activity. *MUST HAVE POWERSHELL LOGGING ENABLED*

[![MIT License][license-shield]][license-url]
[![LinkedIn][linkedin-shield]][linkedin-url]
[![your-own-soc-free-for-life-tier](https://img.shields.io/badge/Get%20Started-FREE%20FOR%20LIFE%20TIER-orange)](https://www.socfortress.co/trial.html)

## [Enable Powershell Logging](https://docs.splunk.com/Documentation/UBA/5.1.0/GetDataIn/AddPowerShell#:~:text=Configure%20module%20logging%20for%20PowerShell,on%20Module%20Logging%20to%20enabled.)

## PowerView cmdlets (100543)

100543 (level 12) alerts on a script block (event 4104, logged at Verbose) that is exactly one of the PowerView cmdlet
names in `malicious-powershell`, letter case included: someone typing `Get-DomainController` at a prompt, for one. With
arguments, in other letter case or inside a longer script, the block stays on 100541. Other rules take 7 of the list's
122 names first: 101312, 101313 and 101318 (level 10), and Wazuh's own 91806 (level 3) for `Get-NetUser`.
`wazuh_socfortress_rules.sh` copies the list to `/var/ossec/etc/lists` and names it in the `<ruleset>`: see
[CDB lists](../README.md#cdb-lists). Without it, Wazuh ignores 100543 (warning 7616).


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

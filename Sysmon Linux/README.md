[<img src="../images/logo_orange.svg" align="right" width="100" height="100" />](https://www.socfortress.co/)

# Sysmon For Linux [![Awesome](https://img.shields.io/badge/SOCFortress-Worlds%20First%20Free%20Cloud%20SOC-orange)](https://www.socfortress.co/trial.html)
> Sysmon for Linux to collect more endpoint telemetry. MUST INCLUDE the decoder-linux-sysmon.xml file under /var/ossec/etc/decoders/ or the Manager will fail to restart.

[![MIT License][license-shield]][license-url]
[![LinkedIn][linkedin-shield]][linkedin-url]
[![your-own-soc-free-for-life-tier](https://img.shields.io/badge/Get%20Started-FREE%20FOR%20LIFE%20TIER-orange)](https://www.socfortress.co/trial.html)
##
* DNS Queries
* File Hashes
* Network Connections
* And More!

## Connections to uncommon ports (200204)

200204 (level 10) alerts on a Sysmon for Linux network connection (Event 3) to a destination port that isn't in
`common-ports`, the list the Windows Sysmon pack's 102503 reads:
[`Windows_Sysmon/common-ports`](../Windows_Sysmon/common-ports), one `PORT:` per line. `wazuh_socfortress_rules.sh`
copies it to `/var/ossec/etc/lists` and names it in the `<ruleset>`, and keeps a `common-ports` your manager already
has: see [CDB lists](../README.md#cdb-lists). Without the list, Wazuh ignores 200204 (warning 7616). The list says
which ports are normal on your network, so add the ports your Linux servers use (a database's, or 55000 for the Wazuh
API) before you rely on the alert.

The Wazuh agent's and the Zabbix agent's own connections never alert: rule 200200 discards them at level 0, which
analysisd tries before 200204.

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

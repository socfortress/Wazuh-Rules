[<img src="../images/logo_orange.svg" align="right" width="100" height="100" />](https://www.socfortress.co/)

# Auditd [![Awesome](https://img.shields.io/badge/SOCFortress-Worlds%20First%20Free%20Cloud%20SOC-orange)](https://www.socfortress.co/trial.html)
> The Linux Audit system provides a way to log events that happen on a Linux system. The recording options offered by the Audit system is extensive — process, network, file, user login/logout events, etc. 
> Must have Auditd installed.

[![MIT License][license-shield]][license-url]
[![LinkedIn][linkedin-shield]][linkedin-url]
[![your-own-soc-free-for-life-tier](https://img.shields.io/badge/Get%20Started-FREE%20FOR%20LIFE%20TIER-orange)](https://www.socfortress.co/trial.html)

## [Auditd Rules](https://github.com/socfortress/Wazuh-Rules/blob/main/Auditd/auditd.rules)
Use the provided auditd rules to get started.

Use custom decoders rather than the ones provided by Wazuh. I was seeing issues during testing with their provided decoders.

Remember to exclude Wazuh's own auditd decoders and rules: add these two lines to the `<ruleset>` block of the
manager's `/var/ossec/etc/ossec.conf`, then restart the manager (`systemctl restart wazuh-manager`).

```xml
<decoder_exclude>ruleset/decoders/0040-auditd_decoders.xml</decoder_exclude>
<rule_exclude>0365-auditd_rules.xml</rule_exclude>
```

Anywhere inside the block will do: Wazuh reads every exclusion before it loads the folders. Keep the block's other
lines as they are. Its `<list>` lines load the CDB lists that rules read: Wazuh's own (without the three
`etc/lists/malicious-ioc` lists, Wazuh ignores its rules 99901-99920, warning 7616) and the SOCFortress ones, which
`wazuh_socfortress_rules.sh` names there (see [CDB lists](../README.md#cdb-lists)). On a cluster, every node needs the
two lines: the master's `ossec.conf` doesn't reach the workers.

## Shell startup files (200120)

200120 alerts on an auditd PATH record whose `audit.directory.name` is one of the files in `bash_profile`, written out
in full as in the list (`/etc/profile`, `/root/.bashrc`). A `.bashrc`, `.bash_profile` or `.profile` anywhere else ends
on 200121. `wazuh_socfortress_rules.sh` copies the list to `/var/ossec/etc/lists` and names it in the `<ruleset>`, and
keeps a `bash_profile` your manager already has: see [CDB lists](../README.md#cdb-lists). Without it, Wazuh ignores
200120 (warning 7616).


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

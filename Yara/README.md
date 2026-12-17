[<img src="../images/logo_orange.svg" align="right" width="100" height="100" />](https://www.socfortress.co/)

# YARA Integration [![Awesome](https://img.shields.io/badge/SOCFortress-Worlds%20First%20Free%20Cloud%20SOC-orange)](https://www.socfortress.co/trial.html)
> YARA is a tool aimed at (but not limited to) helping malware researchers to identify and classify malware samples. With YARA you can create descriptions of malware families (or whatever you want to describe) based on textual or binary patterns. Each description, a.k.a. rule, consists of a set of strings and a boolean expression which determine its logic.

_Must have YARA installed on your endpoints_

[![MIT License][license-shield]][license-url]
[![LinkedIn][linkedin-shield]][linkedin-url]
[![your-own-soc-free-for-life-tier](https://img.shields.io/badge/Get%20Started-FREE%20FOR%20LIFE%20TIER-orange)](https://www.socfortress.co/trial.html)

## [YARA Github](https://github.com/virustotal/yara)
Set your YARA scan to run at set intervals by incorporating a Cronjob to run the yara_full_scan.sh script.

## Setup

On each Linux endpoint:

1. Install YARA, so that `/usr/bin/yara` exists (`apt install yara` on Debian and Ubuntu).
2. Compile your YARA rules, with the `yarac` of that same YARA, to the path the script reads:

   ```sh
   yarac /path/to/your/rules.yar /usr/share/yara/yara_base_ruleset_compiled.yar
   ```

   The script loads it with `yara -C`, which reads only a compiled ruleset: it refuses a `.yar` source file, and a
   ruleset another YARA version compiled.
3. Copy `yara_full_scan.sh` to the endpoint, for example to `/usr/local/sbin/`, make it executable
   (`chmod 750`), and run it from root's crontab, for example every night at 02:00:

   ```
   0 2 * * * /usr/local/sbin/yara_full_scan.sh
   ```

   It scans every file under `/home/`, `/root/` and `/opt/`, and every file on the disk whose path contains `.sh`,
   `.bin` or `.js`. The two arrays at the top of the script set those.

The script appends a line for each match, error and warning to `/var/ossec/logs/active-responses.log`, which the Wazuh
agent reads in its default configuration.

## Alerts

| Rule | Level | When |
|---|---|---|
| 200103 | 12 | A YARA rule matched a file. The alert names the YARA rule (`yara_info`), and has its metadata (`yara_metadata`, empty for a rule without a `meta` section) and the file (`file`). |
| 200101 | 5 | YARA couldn't load the compiled ruleset, so nothing was scanned, or couldn't scan a file. `error_message` says why. |
| 200102 | 7 | YARA warned about a file, for example that a string matched too often, so a rule's result may be wrong (`warning_message`). |

Their parent, 200100, takes every `wazuh-yara:` line first, and doesn't alert on its own. It is level 0 so that Wazuh
tries it before its own generic syslog rules, which would otherwise take a line with a word such as `error`, `attack`
or `failed`.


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

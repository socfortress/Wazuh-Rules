[<img src="../images/logo_orange.svg" align="right" width="100" height="100" />](https://www.socfortress.co/)

# GitHub [![Awesome](https://img.shields.io/badge/SOCFortress-Worlds%20First%20Free%20Cloud%20SOC-orange)](https://www.socfortress.co/trial.html)
> Organisation audit-log detections for Wazuh's github module.

[![MIT License][license-shield]][license-url]
[![LinkedIn][linkedin-shield]][linkedin-url]
[![your-own-soc-free-for-life-tier](https://img.shields.io/badge/Get%20Started-FREE%20FOR%20LIFE%20TIER-orange)](https://www.socfortress.co/trial.html)

## Rules (202300-202399)

Wazuh's own github rules keep most audit events at level 3-9, including a repository made public,
an organisation owner added and branch protection removed. These raise them to 12 and above.

| Rule | Level | What it detects |
|---|---|---|
| 202300 | 13 | Repository made public |
| 202301 | 13 | Organisation owner added, or a member promoted to owner |
| 202302 | 12 | Repository admin added |
| 202303, 202304 | 12 | Repository deleted, transferred |
| 202305 | 12 | Branch protection removed or bypassed |
| 202306 | 12 | Secret scanning turned off (repository, organisation, new repositories) |
| 202307 | 12 | Webhook created |
| 202308 | 12 | GitHub App installed |
| 202309 | 12 | One actor cloned 50 repositories in 10 minutes (needs the audit log's Git events, GitHub Enterprise Cloud only) |

## Requirements

Wazuh's [github module](https://documentation.wazuh.com/current/cloud-security/github/index.html), for example:

```xml
<github>
  <enabled>yes</enabled>
  <interval>1m</interval>
  <time_delay>1m</time_delay>
  <curl_max_size>1M</curl_max_size>
  <only_future_events>yes</only_future_events>
  <api_auth>
    <org_name>ORGANISATION</org_name>
    <api_token>TOKEN</api_token>
  </api_auth>
  <api_parameters>
    <event_type>all</event_type>
  </api_parameters>
</github>
```

`event_type` `all` includes the Git events 202309 counts; `web` leaves them out.

## Tuning

Organisations that install apps or create webhooks often can lower 202307 and 202308 with a
level-3 child for the trusted `github.actor`.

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

[<img src="../images/logo_orange.svg" align="right" width="100" height="100" />](https://www.socfortress.co/)

# Microsoft Entra ID [![Awesome](https://img.shields.io/badge/SOCFortress-Worlds%20First%20Free%20Cloud%20SOC-orange)](https://www.socfortress.co/trial.html)
> Entra ID Protection risk detections, read from Microsoft Graph by Wazuh's ms-graph module.

[![MIT License][license-shield]][license-url]
[![LinkedIn][linkedin-shield]][linkedin-url]
[![your-own-soc-free-for-life-tier](https://img.shields.io/badge/Get%20Started-FREE%20FOR%20LIFE%20TIER-orange)](https://www.socfortress.co/trial.html)

## Rules (202600-202699)

Wazuh's own ms-graph rules keep every risk detection at level 3 (99657, 99658). These raise the
ones that matter. Low and hidden risk levels, and detections already dismissed, remediated or
confirmed safe, stay at 3.

| Rule | Level | What it detects |
|---|---|---|
| 202600 | 14 | Risk state confirmed compromised |
| 202601 | 14 | An administrator confirmed the account compromised |
| 202602 | 13 | High-risk detection, still open (users and service principals) |
| 202603 | 12 | Leaked credentials, token issuer anomaly, attempted PRT access or anomalous token, whatever Microsoft's level |
| 202604 | 12 | Medium-risk detection, still open |

## Requirements

Wazuh's [ms-graph module](https://documentation.wazuh.com/current/cloud-security/office365/monitoring-ms-graph-activity.html)
with the identityProtection resource. The app registration needs the Graph application permission
`IdentityRiskEvent.Read.All` (admin consent); full detail needs Entra ID P2.

```xml
<ms-graph>
  <enabled>yes</enabled>
  <only_future_events>yes</only_future_events>
  <curl_max_size>10M</curl_max_size>
  <run_on_start>yes</run_on_start>
  <interval>5m</interval>
  <version>v1.0</version>
  <api_auth>
    <client_id>CLIENT-ID</client_id>
    <tenant_id>TENANT-ID</tenant_id>
    <secret_value>SECRET</secret_value>
    <api_type>global</api_type>
  </api_auth>
  <resource>
    <name>identityProtection</name>
    <relationship>riskDetections</relationship>
    <relationship>servicePrincipalRiskDetections</relationship>
  </resource>
</ms-graph>
```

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

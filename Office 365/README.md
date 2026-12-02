[<img src="../images/logo_orange.svg" align="right" width="100" height="100" />](https://www.socfortress.co/)

# Microsoft Office 365 [![Awesome](https://img.shields.io/badge/SOCFortress-Worlds%20First%20Free%20Cloud%20SOC-orange)](https://www.socfortress.co/trial.html)
> Microsoft provides a single pane of glass for all Office 365 tasks through the Office 365 management APIs. This includes service communications, security, compliance, reporting and auditing related events.

[![MIT License][license-shield]][license-url]
[![LinkedIn][linkedin-shield]][linkedin-url]
[![your-own-soc-free-for-life-tier](https://img.shields.io/badge/Get%20Started-FREE%20FOR%20LIFE%20TIER-orange)](https://www.socfortress.co/trial.html)


## Tutorials
* [WAZUH BLOG POST](https://wazuh.com/blog/monitor-office-365-with-wazuh/)
* [SOCFortress BLOG POST](https://socfortress.medium.com/office-365-mitre-enriched-events-using-wazuh-detection-rules-dc7e53181a8)

## Business email compromise rules for Wazuh's office365 module (202500-202599)

`202500-office365_bec.xml` is for Wazuh's built-in
[office365 module](https://documentation.wazuh.com/current/cloud-security/office365/index.html)
(`<office365>` in ossec.conf, fields `office365.*`). The 108000 rules in this folder are for the SOCFortress
`office_365.py` integration (fields `office_365.*`). The two can run side by side.

Wazuh's own office365 rules keep audit events at level 3-10 and have no rule for mail forwarding,
app consent or MFA changes. These add them at 12 and above:

| Rules | What they detect |
|---|---|
| 202500-202502 | Inbox rules that forward, redirect or hide mail; mailbox forwarding (13) |
| 202503 | Consent to an application |
| 202504, 202540 | Privileged directory role granted; an application adding a role member. 202541 (level 5): PIM activations |
| 202505 | Credentials added to a service principal |
| 202506 | FullAccess to a mailbox |
| 202507, 202534 | MFA methods changed; per-user MFA disabled. 202542 (level 3): Microsoft services refreshing Authenticator details |
| 202508 | Mailbox audit bypass, admin audit logging changed |
| 202510-202512 | DLP: high-severity matches visible outside the organisation, or on credentials |
| 202520, 202528-202530 | Anti-phishing, transport, DLP and malware filter rules removed or disabled |
| 202521-202523 | Accepted or federated domains changed (13), domain federation changed (13), domain added |
| 202524, 202525 | Exchange management role assigned; ApplicationImpersonation or Mailbox Import Export (13) |
| 202526, 202527 | Transport rule created; changed to copy or redirect mail |
| 202531 | Copilot: prompt flagged as a jailbreak attempt |
| 202532 | Known mail-harvesting applications (by application ID) |
| 202533 | `full_access_as_app` (every mailbox) granted to an application (13) |
| 202535 | SourceAnchor (ImmutableId) changed |
| 202536 | Privileged custom role created |
| 202537 | A user reported a sign-in as not theirs |
| 202538, 202539 | PIM role settings changed; conditional access policy deleted |

Field formats were checked against a week of a real tenant's audit events. A replay of 5,191 real
events raised no alert from these rules.

Subscriptions needed: `Audit.Exchange`, `Audit.AzureActiveDirectory`, and `Audit.General` (Copilot
and Purview records); `DLP.All` for 202510-202512.

```xml
<office365>
  <enabled>yes</enabled>
  <interval>1m</interval>
  <curl_max_size>1M</curl_max_size>
  <only_future_events>yes</only_future_events>
  <api_auth>
    <tenant_id>TENANT-ID</tenant_id>
    <client_id>CLIENT-ID</client_id>
    <client_secret>SECRET</client_secret>
    <api_type>commercial</api_type>
  </api_auth>
  <subscriptions>
    <subscription>Audit.AzureActiveDirectory</subscription>
    <subscription>Audit.Exchange</subscription>
    <subscription>Audit.SharePoint</subscription>
    <subscription>Audit.General</subscription>
    <subscription>DLP.All</subscription>
  </subscriptions>
</office365>
```

Tests: see [`tests/`](../tests/README.md).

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

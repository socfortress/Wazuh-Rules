[<img src="../images/logo_orange.svg" align="right" width="100" height="100" />](https://www.socfortress.co/)

# Google Cloud [![Awesome](https://img.shields.io/badge/SOCFortress-Worlds%20First%20Free%20Cloud%20SOC-orange)](https://www.socfortress.co/trial.html)
> Cloud Audit Logs and Security Command Center detections for Wazuh's gcp-pubsub module.

[![MIT License][license-shield]][license-url]
[![LinkedIn][linkedin-shield]][linkedin-url]
[![your-own-soc-free-for-life-tier](https://img.shields.io/badge/Get%20Started-FREE%20FOR%20LIFE%20TIER-orange)](https://www.socfortress.co/trial.html)

## Rules (202400-202499)

Wazuh's own gcp rules keep Cloud Audit Logs at level 3 or below and have no rule for IAM policy
changes or Security Command Center findings. These raise the events that matter to 12 and above.

| Rule | Level | What it detects |
|---|---|---|
| 202400, 202416 | 13 | Audit logging turned off for a service; an account exempted from audit logging |
| 202417 | 12 | A failed attempt to turn off audit logging for all services |
| 202401 | 13 | Owner, editor or an administrator role granted |
| 202402 | 12 | Service account impersonation granted (token creator, user, key admin, ...) |
| 202409 | 12 | A personal Google account (gmail.com, googlemail.com, googlegroups.com) given access |
| 202431 | 13 | A personal Google account invited to own a project |
| 202403, 202422 | 13 | Storage bucket or object made public |
| 202421 | 13 | BigQuery dataset made public |
| 202425 | 12 | Disk, image or snapshot shared with a person |
| 202404, 202405 | 13 | Logging sink or log bucket deleted; sink disabled |
| 202406 | 12 | Log exclusion created |
| 202429 | 13 | Cloud Logging or Pub/Sub API turned off for a project |
| 202430 | 12 | Secret Manager or Cloud Composer API turned off |
| 202407 | 12 | Service account key created |
| 202418 | 12 | An API key's value read (needs ADMIN_READ Data Access logs for apikeys.googleapis.com) |
| 202419 | 13 | Google disabled a service account key it found leaked in public |
| 202408 | 12 | Firewall rule open to 0.0.0.0/0 or ::/0 |
| 202423 | 12 | Cloud Armor policy or rule deleted |
| 202424 | 12 | Cloud SQL backup deleted |
| 202426, 202427 | 12 | Who may manage a VM changed; a VM given another service account |
| 202428 | 7 | VM resized (context: crypto-mining goes with it) |
| 202432 | 12 | VPC network deleted |
| 202433 | 7 | VPC route deleted (context) |
| 202410 | 7 | Security Command Center misconfiguration finding |
| 202434 | 12 | The same, high or critical |
| 202411 | 7 | Security Command Center threat finding |
| 202412, 202413 | 12, 13 | The same, high; critical |
| 202414, 202415 | 5 | A high or critical finding no longer active, or muted |
| 202420 | 5 | Cloud DNS SERVFAIL (stock 65020, level 12): a name server problem, not an attack |

Failed calls (log severity ERROR) are not raised, except 202417.

## Requirements

Wazuh's [gcp-pubsub module](https://documentation.wazuh.com/current/cloud-security/gcp/index.html)
reading a Pub/Sub subscription that gets:

- the Cloud Audit Logs, from a log sink (project, folder or organisation level), and
- for 202410-202415 and 202434, Security Command Center findings, from an SCC notification config.

```xml
<gcp-pubsub>
  <pull_on_start>yes</pull_on_start>
  <interval>1m</interval>
  <project_id>PROJECT</project_id>
  <subscription_name>SUBSCRIPTION</subscription_name>
  <credentials_file>/var/ossec/wodles/gcloud/credentials.json</credentials_file>
</gcp-pubsub>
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

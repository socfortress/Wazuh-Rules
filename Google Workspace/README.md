[<img src="../images/logo_orange.svg" align="right" width="100" height="100" />](https://www.socfortress.co/)

# Google Workspace [![Awesome](https://img.shields.io/badge/SOCFortress-Worlds%20First%20Free%20Cloud%20SOC-orange)](https://www.socfortress.co/trial.html)
> Account takeover, admin changes and consent phishing in Google Workspace, from Wazuh's gcp-pubsub module. Built with school districts in mind.

[![MIT License][license-shield]][license-url]
[![LinkedIn][linkedin-shield]][linkedin-url]
[![your-own-soc-free-for-life-tier](https://img.shields.io/badge/Get%20Started-FREE%20FOR%20LIFE%20TIER-orange)](https://www.socfortress.co/trial.html)

## Rules (202800-202899)

Wazuh's own gcp rules keep every Workspace audit event at level 3 and can't tell a sign-in from a super admin
grant. These raise what matters.

| Rule | Level | What it detects |
|---|---|---|
| 202800 | 3 | Any Workspace audit event (the parent of the rules below) |
| 202801 | 5 | Failed sign-in |
| 202802 | 10 | 10 failed sign-ins for one account in 5 minutes (brute force) |
| 202803 | 12 | Failed sign-ins from one address across 15 accounts in 10 minutes (password spray) |
| 202804 | 10 | A sign-in that worked but Google marked suspicious |
| 202805 | 12 | Google blocked a suspicious sign-in (including less secure apps and scripts) |
| 202806 | 13 | Google warned of a government-backed attack |
| 202807 | 13 | Google suspended an account for a leaked password or a hijacking |
| 202808 | 10 | 2-Step Verification turned off for a user |
| 202809 | 14 | Likely takeover: a suspicious sign-in, then 2-Step Verification turned off on that account within an hour |
| 202810 | 12 | Mail forwarding to an address outside the domain |
| 202820 | 12 | Admin role assigned |
| 202821, 202826 | 14 | Super admin role assigned; super admin rights granted |
| 202822 | 13 | 2-Step Verification enforcement turned off for an org unit or the domain |
| 202823 | 8 | A user's data transferred to another account |
| 202824 | 5 | User deleted |
| 202825 | 12 | 10 users deleted by one admin in 10 minutes |
| 202830 | 8 | A user gave an app access to their Gmail or to all of their Drive (drive.file, an app's own files, is left out) |
| 202831 | 12 | 10 such grants across different users in 30 minutes (consent phishing) |

The event and parameter names come from Google's Login, Admin and OAuth Token audit references and its published
Cloud Logging samples. **They have not yet been run against a live tenant.** If one of these rules misses or
misfires on your events, open an issue with the event (names and addresses removed).

## What your Workspace edition gets

Workspace sends these logs to Google Cloud when **Share data with Google Cloud services** is on. What it shares
depends on the edition:

| Log | Rules | Editions |
|---|---|---|
| Login | 202801-202810 | All, including Education Fundamentals |
| Admin | 202820-202826 | All, including Education Fundamentals |
| OAuth Token (app grants) | 202830-202831 | Enterprise Standard and Plus, Education Standard and Plus, Voice Premier, Cloud Identity Premium |

Drive and Chrome logs reach Cloud Logging only through Google's newer **Cloud Logging export** (Reporting, Data
integrations; Education Standard and Plus and up), under a different log name. Google hasn't published that
format yet, so this pack doesn't cover them.

## Setup

1. **Share Workspace data with Google Cloud.** In the Admin console, as a super admin: Account, Account
   settings, Legal and compliance, Sharing options, **Enabled**, Save. The logs appear in Cloud Logging at
   organization level within minutes.
2. **Route them to Pub/Sub.** Create a Pub/Sub topic and a pull subscription, then an organization-level log
   sink to the topic, and give the sink's writer identity the Pub/Sub Publisher role on the topic:

   ```sh
   gcloud logging sinks create wazuh-workspace pubsub.googleapis.com/projects/PROJECT/topics/wazuh-workspace \
     --organization=ORG_ID \
     --log-filter='logName:"cloudaudit.googleapis.com" AND protoPayload.serviceName=("login.googleapis.com" OR "admin.googleapis.com" OR "oauth2.googleapis.com")'
   ```

3. **Point Wazuh's gcp-pubsub module at the subscription** (on the manager, in `ossec.conf`), with a service
   account key that has the Pub/Sub Subscriber role:

   ```xml
   <gcp-pubsub>
     <pull_on_start>yes</pull_on_start>
     <interval>1m</interval>
     <project_id>PROJECT</project_id>
     <subscription_name>SUBSCRIPTION</subscription_name>
     <credentials_file>/var/ossec/wodles/gcloud/credentials.json</credentials_file>
   </gcp-pubsub>
   ```

4. **Install the rules** with the repository's `wazuh_socfortress_rules.sh`, as for every other pack.

If you already send Google Cloud audit logs to Wazuh for the [GCP pack](../GCP/README.md), an organization-level
sink without the serviceName filter carries both.

## K-12 starter kit

Most districts run Google Workspace for students and a mix of Workspace, Microsoft 365 and Windows for staff.
Turn on, in this order:

| If the district has | Turn on | Why |
|---|---|---|
| Google Workspace | This pack | Student account takeovers, consent phishing, super admin changes |
| Microsoft 365 or Exchange Online | [Office 365](../Office%20365/README.md) | Mail forwarding and inbox rules on business office accounts, app consent, MFA changes |
| Entra ID P2 | [Microsoft Entra ID](../Microsoft%20Entra%20ID/README.md) | Microsoft's own risky sign-in and leaked credential detections |
| Windows staff machines and servers | [Sysmon for Windows](../Windows_Sysmon), [Endpoint Threats](../Endpoint%20Threats) | Ransomware precursors, credential theft on the machines that hold student records |
| Active Directory | [Active Directory Attacks](../Active%20Directory%20Attacks) | Kerberoasting and DCSync against the district domain |

Chromebooks themselves don't run the Wazuh agent; their sign-ins and app grants are covered by this pack.

## Try it without a tenant

[`samples/`](samples) holds 84 made-up events from a fictional district (Ridgeview ISD) as gcp-pubsub delivers
them: a password spray across student accounts, a business office takeover ending in mail forwarding, a consent
phishing wave, and a hijacked IT account making a super admin.

```sh
python3 samples/make_samples.py                 # rebuilds google_workspace_k12_demo.jsonl
# on a LAB manager only: the events become real alerts
sudo /var/ossec/framework/python/bin/python3 samples/replay_samples.py samples/google_workspace_k12_demo.jsonl
```

[`grafana/google_workspace_k12.json`](grafana) is a Grafana dashboard over these alerts for the OpenSearch data
source, with the field names SOCFortress CoPilot's stack stores (`rule_*`, `data_gcp_*`). Import it under
Dashboards, New, Import, and pick your wazuh-alerts data source.

## Tests

See [`tests/`](../tests/README.md): phases `google_workspace`, `google_workspace_bruteforce`,
`google_workspace_spray`, `google_workspace_takeover`, `google_workspace_mass_delete` and
`google_workspace_consent_wave`.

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
[license-shield]: https://img.shields.io/badge/Help%20Desk-Help%20Desk-blue
[license-url]: https://servicedesk.socfortress.co/help/2979687893
[linkedin-shield]: https://img.shields.io/badge/Visit%20Us-www.socfortress.co-orange
[linkedin-url]: https://www.socfortress.co/

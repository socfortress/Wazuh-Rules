[<img src="../images/logo_orange.svg" align="right" width="100" height="100" />](https://www.socfortress.co/)

# Active Directory Attacks [![Awesome](https://img.shields.io/badge/SOCFortress-Worlds%20First%20Free%20Cloud%20SOC-orange)](https://www.socfortress.co/trial.html)
> Kerberoasting, AS-REP roasting, DCSync and object takeover, detected from the domain controllers' Security log.

[![MIT License][license-shield]][license-url]
[![LinkedIn][linkedin-shield]][linkedin-url]
[![your-own-soc-free-for-life-tier](https://img.shields.io/badge/Get%20Started-FREE%20FOR%20LIFE%20TIER-orange)](https://www.socfortress.co/trial.html)

## Rules (202100-202199)

| Rule | Level | What it detects |
|---|---|---|
| 202100 | 0 | Every successful service ticket (4769) that stock 92651 has not already taken (those from an IPv4 address). Stock rule 60106 would store each one as a level-3 "Windows Logon Success"; this keeps them out of the index unless a rule below matches |
| 202101 | 10 | An RC4 service ticket (0x17 or 0x18) for a user's service account: what Kerberoasting asks for. Computer accounts and krbtgt are left out |
| 202102 | 12 | 4 or more of those from one address in 2 minutes: Kerberoasting |
| 202103 | 12 | A TGT issued without pre-authentication (4768, pre-auth type 0): AS-REP roasting |
| 202104 | 14 | Directory replication rights used by an account that isn't a computer (4662): DCSync |
| 202105 | 3 | The same by Microsoft Entra Connect's `MSOL_` sync account, which replicates by design. Still stored: a stolen `MSOL_` password can DCSync |
| 202110 | 12 | A key added to `msDS-KeyCredentialLink` (5136) by an account that isn't a computer: shadow credentials |
| 202111 | 3 | The same by Microsoft Entra Connect's `MSOL_` sync account, which writes back Windows Hello for Business keys |
| 202112 | 12 | `msDS-AllowedToActOnBehalfOfOtherIdentity` set (5136): resource-based constrained delegation |
| 202113 | 13 | The permissions of `AdminSDHolder` changed (5136), which are copied to every protected account and group |
| 202114 | 10 | A service principal name added to a user account (5136): targeted Kerberoasting |

## Requirements

On every domain controller, audit "Success" for:

- Kerberos Service Ticket Operations (4769)
- Kerberos Authentication Service (4768)
- Directory Service Access (4662), with an audit (SACL) entry on the domain root for the three
  replication rights

202110-202114 also need, on every domain controller, Directory Service Changes (5136), with audit
(SACL) entries for successful writes to:

| Attribute | Objects | Rules |
|---|---|---|
| `msDS-KeyCredentialLink` | users and computers | 202110, 202111 |
| `msDS-AllowedToActOnBehalfOfOtherIdentity` | computers | 202112 |
| permissions (Write DACL) | `CN=AdminSDHolder,CN=System` | 202113 |
| `servicePrincipalName` | users | 202114 |

Without an audit entry on the object, Windows logs no 5136 and these rules stay silent. The script below
doesn't add these entries.

[`dc_audit_policy.ps1`](dc_audit_policy.ps1) shows what is missing and, with `-Apply`, turns it on.
On a production domain, set the subcategories in the Default Domain Controllers Policy GPO instead
(a GPO overrides `auditpol`); the domain-root audit entry is the same either way.

The Wazuh agent on each domain controller must collect the Security channel (it does by default).

## Tuning

- Service accounts that only support RC4 will raise 202101 on every ticket. Move them to AES, or add
  a level-3 child of 202101 for their `serviceName`.
- 202104 fires on any non-computer account that replicates. Backup or identity products that read
  the directory with replication rights need a level-3 child of 202104 for their account, like 202105.
  With the Windows Sigma rules installed, 300003 (level 15) takes a replication request first unless the
  account's name starts with `MSOL_`, so such an exception needs a level-3 child of 300003 as well.

- 202110 leaves computer accounts out, because devices register their own keys. A key that a relayed
  computer account writes to its own object therefore stays on stock 60229 (level 4). AD FS or another
  product that writes this attribute with a user account needs a level-3 child of 202110, like 202111.
- 202114 also fires when an administrator sets up a service account. Compare the subject and the time with
  your change records.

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

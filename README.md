[<img src="images/logo_orange.svg" align="right" width="100" height="100" />](https://www.socfortress.co/)

# Advanced Wazuh Detection Rules [![Awesome](https://img.shields.io/badge/SOCFortress-Worlds%20First%20Free%20Cloud%20SOC-orange)](https://www.socfortress.co/trial.html)
> The SOCFortress Team has committed to contributing to the Open Source community. We hope you find these rulesets helpful and robust as you work to keep your networks secure.


[![Forks][forks-shield]][forks-url]
[![Stargazers][stars-shield]][stars-url]
[![MIT License][license-shield]][license-url]
[![LinkedIn][linkedin-shield]][linkedin-url]
[![your-own-soc-free-for-life-tier](https://img.shields.io/badge/Get%20Started-FREE%20FOR%20LIFE%20TIER-orange)](https://www.socfortress.co/trial.html)

<!-- PROJECT LOGO -->
<br />
<div align="center">
  <a href="https://github.com/socfortress/Wazuh-Rules">
    <img src="images/logo_orange.svg" alt="Logo" width="100" height="100">
    <img src="images/wazuh_logo.png" alt="Logo">
  </a>

  <h3 align="center">Advanced Wazuh Detection Rules</h3>

  <p align="center">
    Have Wazuh deployed and ingesting your logs but looking for some better detection rules? Look no further. The objective for this repo is to provide the Wazuh community with rulesets that are more accurate, descriptive, and enriched from various sources and integrations.
    <br />
    <a href="https://www.socfortress.co/index.html"><strong>Worlds First Open Source Cloud SOC »</strong></a>
    <br />
    <br />
    <a href="https://documentation.wazuh.com/current/index.html">Wazuh Docs</a>
    ·
    <a href="https://www.socfortress.co/trial.html">FREE FOR LIFE TIER</a>
    ·
    <a href="https://socfortress.medium.com/">Our Blog</a>
  </p>
</div>


<!-- TABLE OF CONTENTS -->
<details>
  <summary>Table of Contents</summary>
  <ol>
    <li>
      <a href="#about-this-repo">About This Repo</a>
      <ul>
        <li><a href="#supported-rules-and-integrations">Supported Rules and Integrations</a></li>
      </ul>
    </li>
    <li>
      <a href="#getting-started">Getting Started</a>
      <ul>
        <li><a href="#prerequisites">Prerequisites</a></li>
        <li><a href="#installation">Installation</a></li>
      </ul>
    </li>
    <li><a href="#contributing">Contributing</a></li>
    <li><a href="#releases">Releases</a></li>
    <li><a href="#contact">Contact</a></li>
    <li><a href="#acknowledgments">Acknowledgments</a></li>
  </ol>
</details>



<!-- ABOUT THE PROJECT -->
## About This Repo

The objective for this repo is to provide the Wazuh community with rulesets that are more accurate, descriptive, and enriched from various sources and integrations.

Here's why:
* Detection rules can be a tricky business and we believe everyone should have access to a strong and growing ruleset.
* Wazuh serves as a great EDR agent, however the default rulesets are rather laxed (in our opinion). We wanted to start building a strong repo of Wazuh rules for the community to implement themselves and expand upon as new threats arise.
* Cybersecurity is hard enough, let's work together :smile:


<p align="right">(<a href="#readme-top">back to top</a>)</p>


### Supported Rules and Integrations

Below are the current rules and integrations currently contained within this repo. Integrations, such as Office365, Trend Micro, etc. will have scripts provided within their respective folders for use. Feel free to build upon these scripts and contribute back :smile:

* [Sysmon for Windows](https://github.com/socfortress/Wazuh-Rules/tree/main/Windows_Sysmon)
* [Sysmon for Linux](https://github.com/socfortress/Wazuh-Rules/tree/main/Sysmon%20Linux)
* [Office365](https://github.com/socfortress/Wazuh-Rules/tree/main/Office%20365)
* [Microsoft Entra ID](https://github.com/socfortress/Wazuh-Rules/tree/main/Microsoft%20Entra%20ID) (Identity Protection risk detections)
* [Active Directory Attacks](https://github.com/socfortress/Wazuh-Rules/tree/main/Active%20Directory%20Attacks) (Kerberoasting, AS-REP roasting, DCSync)
* [AWS](https://github.com/socfortress/Wazuh-Rules/tree/main/AWS) (CloudTrail, GuardDuty, Security Hub)
* [Google Cloud](https://github.com/socfortress/Wazuh-Rules/tree/main/GCP) (Cloud Audit Logs, Security Command Center)
* [GitHub](https://github.com/socfortress/Wazuh-Rules/tree/main/GitHub) (organisation audit log)
* [Microsoft Defender](https://github.com/socfortress/Wazuh-Rules/tree/main/Office%20Defender)
* [Sophos](https://github.com/socfortress/Wazuh-Rules/tree/main/Sophos)
* [MISP](https://github.com/socfortress/Wazuh-Rules/tree/main/MISP)
* [Osquery](https://github.com/socfortress/Wazuh-Rules/tree/main/Osquery)
* [Yara](https://github.com/socfortress/Wazuh-Rules/tree/main/Yara)
* [Suricata](https://github.com/socfortress/Wazuh-Rules/tree/main/Suricata)
* [Packetbeat](https://github.com/socfortress/Wazuh-Rules/tree/main/Packetbeat)
* [Falco](https://github.com/socfortress/Wazuh-Rules/tree/main/Falco)
* [Modsecurity](https://github.com/socfortress/Wazuh-Rules/tree/main/Modsecurity)
* [F-Secure](https://github.com/socfortress/Wazuh-Rules/tree/main/F-Secure)
* [Domain Stats](https://github.com/socfortress/Wazuh-Rules/tree/main/Domain%20Stats)
* [Snyk](https://github.com/socfortress/Wazuh-Rules/tree/main/Snyk)
* [Autoruns](https://github.com/socfortress/Wazuh-Rules/tree/main/Windows%20Autoruns)
* [Sigcheck](https://github.com/socfortress/Wazuh-Rules/tree/main/Windows%20Sysinternals%20Sigcheck)
* [Powershell](https://github.com/socfortress/Wazuh-Rules/tree/main/Windows%20Powershell)
* [Crowdstrike](https://github.com/socfortress/Wazuh-Rules/tree/main/Crowdstrike)
* [Alienvault](https://github.com/socfortress/Wazuh-Rules/tree/main/Domain%20Stats)
* [Agentic AI Attacks](https://github.com/socfortress/Wazuh-Rules/tree/main/Agentic%20AI%20Attacks) (AI agent attack frameworks, from [ThreatDefence agentic-attack-detections](https://github.com/ThreatDefence/agentic-attack-detections))
* [Claude Desktop](https://github.com/socfortress/Wazuh-Rules/tree/main/Claude%20Desktop) (AI agent on Windows endpoints)
* [Endpoint Threats](https://github.com/socfortress/Wazuh-Rules/tree/main/Endpoint%20Threats) (attacker techniques, exploited servers and malware campaigns on Windows and Linux endpoints)
* [Microsoft IIS](https://github.com/socfortress/Wazuh-Rules/tree/main/Microsoft%20IIS) (NemesIIS CVE-2026-142748 exploitation and follow-on activity on IIS and ASP.NET servers)
* [MikroTik RouterOS](https://github.com/socfortress/Wazuh-Rules/tree/main/Mikrotik) (logins, VPN sessions and configuration changes on RouterOS 7 routers)
* [SOCFortress WAF](https://github.com/socfortress/Wazuh-Rules/tree/main/WAF) (requests the SOCFortress WAF blocked or detected, sent over syslog; resolves [#54](https://github.com/socfortress/Wazuh-Rules/issues/54))
* Tessian - WIP

### Roadmap

Have an Integration already configured that you'd like to share? Or have an idea for an Integration that you would like help on? Feel free to add it to the Roadmap.
- [ ] Feel free to bring ideas :smile:

<p align="right">(<a href="#readme-top">back to top</a>)</p>

<!-- GETTING STARTED -->
## Getting Started

Feel free to implement all of the rules that are contained within this repo, or pick and choose as you see fit. See our Installation section below for a bash script that can be ran on your Wazuh Manager to quickly put these rules to work!

### Prerequisites

Wazuh-Manager Version 4.x Required.

[Wazuh Install Docs](https://documentation.wazuh.com/current/index.html)

[Need Assistance? - Hire SOCFortress](https://www.socfortress.co/contact_form.html)

### Installation

_You can either manually download the .xml rule files onto your Wazuh Manager or make use of our wazuh_socfortress_rules.sh script_

> :warning: **Check your rule IDs first.** A custom rule that uses the same ID as one of ours doesn't stop the manager on Wazuh 4.5 and later: Wazuh logs warning 7612 ("Only the first occurrence will be considered") and drops whichever of the two rules loads second (Wazuh's own rules load first, then the files in `etc/rules` in name order). One of the two rules stops detecting, and nothing else shows it. Older versions (4.2, for one) refuse to start instead. Each folder's `pack.yml` lists the rule ID ranges its rules use. The script also replaces any file in `etc/rules` or `etc/decoders` with the same name as one of ours, so back up `/var/ossec/etc/rules` and `/var/ossec/etc/decoders` before you run it.


1. Become Root User
2. Run the Script
   ```sh
   curl -so ~/wazuh_socfortress_rules.sh https://raw.githubusercontent.com/socfortress/Wazuh-Rules/main/wazuh_socfortress_rules.sh && bash ~/wazuh_socfortress_rules.sh
   ```

The script backs up `/var/ossec/etc/rules` and `/var/ossec/etc/decoders` into a new `/tmp/wazuh_rules_backup.XXXXXX`
directory, which it keeps, then installs the rule and decoder files, checks them with `wazuh-analysisd -t` and restarts
the manager. After 20 seconds, `wazuh-analysisd` and every daemon that ran before must be running. If the check, the
restart or this health check fails, the script puts back the backup and `ossec.conf`, restarts the manager again if it
had restarted it, and exits 1. `-y` skips the prompt, and `-d` prints each command as it runs.

![Alt Text](https://github.com/socfortress/Wazuh-Rules/blob/main/images/run%20install.gif)

#### CDB lists

Four rules read a CDB list, and Wazuh ignores a rule whose list isn't loaded (warning 7616):

| Rule | List | What it holds |
|---|---|---|
| 100543 | [`Windows Powershell/malicious-powershell`](Windows%20Powershell/malicious-powershell) | PowerView cmdlet names |
| 102503, 200204 | [`Windows_Sysmon/common-ports`](Windows_Sysmon/common-ports) | Destination ports that don't alert (Windows and Linux Sysmon) |
| 200120 | [`Auditd/bash_profile`](Auditd/bash_profile) | Shell startup files |

The script copies each list into `/var/ossec/etc/lists` and names it in the `<ruleset>` of
`/var/ossec/etc/ossec.conf`. A list your manager already has is kept, since lists are where a manager says what is
normal on its network: the script says so when yours differs from ours. If the install then fails, the script puts
`ossec.conf` back with your rules and decoders, and a list it added stays in `etc/lists`, unused.

To install a list by hand, `common-ports` for one:

```sh
cp Windows_Sysmon/common-ports /var/ossec/etc/lists/common-ports
chown wazuh:wazuh /var/ossec/etc/lists/common-ports
chmod 660 /var/ossec/etc/lists/common-ports
```

Then add `<list>etc/lists/common-ports</list>` to the `<ruleset>` block of `/var/ossec/etc/ossec.conf` and restart the
manager (`systemctl restart wazuh-manager`). Each time the manager starts, it rebuilds a list's `.cdb` file when the
list is newer, so a list you edit takes effect at the next restart. On a cluster, the master's `etc/lists` reaches the
workers, but `ossec.conf` doesn't: every node needs the `<list>` lines.

<p align="right">(<a href="#readme-top">back to top</a>)</p>

<!-- CONTRIBUTING -->
## Contributing

Contributions are what make the open source community such an amazing place to learn, inspire, and create. Any contributions you make are **greatly appreciated**.

If you have a suggestion that would make this better, please fork the repo and create a pull request. You can also simply open an issue with the tag "enhancement".
Don't forget to give the project a star! Thanks again!

1. Fork the Project
2. Create your Feature Branch (`git checkout -b ruleCategory/DetectionRule`)
3. Commit your Changes (`git commit -m 'Add some DetectionRules'`)
4. Push to the Branch (`git push origin ruleCategory/DetectionRule`)
5. Open a Pull Request

### Rule packs

Every top-level folder that holds rule or decoder files is a rule pack, described by the `pack.yml` beside them.
CoPilot reads these to tell SOC teams what a pack detects and what it needs before they deploy it.

```yaml
id: microsoft-iis              # lowercase, never changes once published
title: Microsoft IIS
summary: NemesIIS (CVE-2026-142748) exploitation and follow-on activity on IIS and ASP.NET servers
ranges: ["204000-204099"]      # the rule IDs this pack owns: its rules, now and later, go inside them
files: ["204000-iis_nemesiis.xml"]  # rule files (installed into etc/rules)
# decoders: [...]             # decoder files (installed into etc/decoders), when the pack has any
prerequisites:                 # what has to exist for the rules to fire
  - kind: agent_localfile
    rules: ["204000-204002"]   # optional: only some of the pack's rules need it
    text: Collect each IIS site's W3C log (log_format iis)
    snippet: |                 # optional: configuration to copy
      <localfile>
        <location>C:\inetpub\logs\LogFiles\W3SVC1\u_ex*.log</location>
        <log_format>iis</log_format>
      </localfile>
review_by:                     # optional: rule groups to review by a date
  - group: nemesiis_campaign
    date: 2027-06-01
```

A prerequisite's `kind` is one of:

| Kind | What has to exist |
|---|---|
| `sysmon` | Sysmon on the endpoint, or a rule group or event type its configuration must produce |
| `agent_localfile` | A `<localfile>` block: a log file and its `log_format` |
| `agent_query` | An eventchannel channel, or a `<query>` that lets the events through |
| `windows_audit` | A Windows audit or logging policy, SACL or registry setting |
| `endpoint_script` | A script from the pack's folder, run on the endpoint on a schedule |
| `wazuh_module` | A Wazuh module: aws-s3, gcp-pubsub, github, office365, ms-graph, osquery, ... |
| `integration` | A manager-side `<integration>` script or lookup service |
| `active_response` | An `<active-response>` and its command |
| `ossec_ruleset` | A change to the manager's `<ruleset>` block |
| `cdb_list` | A CDB list under `etc/lists` |
| `other` | Anything else, such as a third-party product's own configuration |

A new rule takes an unused ID inside its pack's ranges. A new pack takes a range no other pack uses, clear of Wazuh's own
rule IDs (`python3 -I tests/check_packs.py --ranges` lists every pack's ranges). A new decoder file also goes in the decoder lists
of `wazuh_socfortress_rules.sh` and `tests/run_tests.sh`.

A rule's `<mitre>` IDs must be techniques that Wazuh loads from its MITRE database, listed in
`Agentic AI Attacks/tools/wazuh_mitre_techniques.txt`. For any other ID (a revoked or deprecated technique, or one newer
than Wazuh's database), analysisd logs a warning on every alert of the rule and leaves the ID out of the alert. Use the
technique that replaced a revoked one, or the parent of one that is too new.

A rule that reads a CDB list names it as `etc/lists/NAME`. The list file goes in the pack's folder and in the `lists` of
`install_lists` in `wazuh_socfortress_rules.sh` (which `tests/run_tests.sh` uses too), and a `cdb_list` prerequisite
names the rule with the snippet `<list>etc/lists/NAME</list>`. A list holds one `key:value` per line (the value may be
empty, as in ours): Wazuh drops a line without a `:`, keeps spaces as part of the key and reads `"` as quoting. A
`match_key` lookup compares the whole field with each key, letter case included. `tests/check_packs.py` checks all of
this.

Every pull request runs these checks, which you can run yourself:

```sh
pip install pyyaml && python3 -I tests/check_packs.py   # every pack.yml against the repository
bash tests/run_tests.sh                                   # every rule in a throwaway Wazuh manager (Docker)
python3 -I tools/release.py build                         # what the next release would hold (see Releases)
```

<p align="right">(<a href="#readme-top">back to top</a>)</p>

<!-- RELEASES -->
## Releases

Every push to `main` whose checks pass publishes a signed release of the rule packs. CoPilot reads it to show what is
new or updated and to deploy it ([CoPilot#1447](https://github.com/socfortress/CoPilot/issues/1447)). The release job
in `.github/workflows/ci.yml` builds and signs it with `tools/release.py`, then `tools/publish_release.sh` publishes it
twice:

- as `bundle.json`, the only file on the orphan branch `release`. Each release replaces the branch with one new
  commit, so cloning this repository (as `wazuh_socfortress_rules.sh` does) fetches one bundle, not every release;
- as a GitHub Release tagged `rules-<sequence>` with `bundle.json` attached, which keeps the history and gives a
  manager with no internet access a file to copy.

A release's `sequence` is the number of commits in `main`'s history up to its commit, so it only goes up. Numbers
skip: a push that the next push overtakes before its checks finish gets no release, and neither does a push whose
checks fail.

### What a release holds

`bundle.json` holds every rule and decoder file at that commit, byte for byte as committed, and the manifest that
describes them, signed with Ed25519 (RFC 8032, no prehash):

```json
{"bundle_format": "socfortress-wazuh-rules-bundle/1",
 "manifest": "<base64 of the manifest's exact bytes>",
 "signature": "<base64 of the 64-byte signature over those bytes>",
 "files": {"<file name>": "<base64 of the file>"}}
```

The manifest (`format`: `socfortress-wazuh-rules/1`) is JSON with sorted keys and no spaces:

| Field | What it holds |
|---|---|
| `key_id` | The key that signed it, as named in `tools/release-keys.json` |
| `channel`, `sequence`, `commit`, `created_at` | `stable`, the release's number, its commit on `main` and that commit's time (UTC) |
| `wazuh_tested` | The Wazuh versions CI ran the rules on (`tests/run_tests.sh`) |
| `files` | Every rule and decoder file: `name`, `path`, `dir` (`etc/rules` or `etc/decoders`), `pack`, `sha256`, `size`, and the fields below |
| `packs` | Every `pack.yml` (`id`, `title`, `summary`, `folder`, `ranges`, `files`, `decoders`, `prerequisites`, `review_by`), with `readme` (the path of its README, when it has one) and `changed_in` (the release in which its files last changed) |
| `removed` | The file names that left the repository without being renamed, with every content each had (`sha256_lf`) |
| `samples` | Log lines from `tests/cases.py`, each with the rule and level a Wazuh logtest session must end on |

What a file's entry says about it:

- `sha256_lf` is the SHA-256 of the file with every CRLF made LF, and `previous` lists the same hash of every other
  content the file has had on `main`. A manager's copy whose hash is in `previous` is an older version of this file;
  one that matches neither was changed on that manager.
- `replaces` lists the names the file was renamed from, with every content each had, so that an old copy left on a
  manager can be recognised.
- `rule_ids`, `overwrites` (rules with `overwrite="yes"`), `level0` (rules at level 0), `lists` (the CDB lists its
  rules read) and `parents` (the rule IDs and groups its rules hang off, which the file itself doesn't define).

Samples are log lines, never Windows events: logtest hands every event to analysisd as a line read from a log file,
which a Windows rule never sees. CI's tests send Windows events through analysisd's queue instead. Samples for rules
that fire only after earlier events (frequency rules, and rules whose parents all do) are left out.

Every CoPilot refuses a release past its limits, so `tools/release.py build` (run on every pull request) refuses it
first: a pack's title, folder, a file name, a parent group or a sample's name or location at most 255 characters, a
summary or a prerequisite's text 4096, a snippet or a sample's event 65536, no list longer than 10000, ranges as
`100000` or `100000-100999`, and Wazuh versions as `4.14.11`. They are `LIMITS` in `tools/release.py` and CoPilot's
`backend/app/wazuh_rule_packs/schema/manifest.py`: change both together.

### Checking a release

CoPilot checks the signature with the public keys in its own code before it reads the manifest, then checks that
the manifest's `key_id` names the key that verified it, and that every file's hash and size match. It keeps the
latest release it verified, and treats an earlier sequence as nothing new. The same checks, against
`tools/release-keys.json`:

```sh
git fetch origin release && git show origin/release:bundle.json > bundle.json   # or a GitHub Release's bundle.json
python3 -I tools/release.py verify bundle.json
```

`verify` and the signing need an OpenSSL 3 binary. macOS's `openssl` is LibreSSL, which can't do Ed25519 this way:
`brew install openssl@3`, then pass `--openssl "$(brew --prefix openssl@3)/bin/openssl"`.

### The signing key (maintainers)

The release job signs with a private key that only GitHub holds, in the `release` environment. Until that is set up,
the job skips with a warning and publishes nothing. To set it up:

1. On a machine you trust, make the key pair:

   ```sh
   python3 -I tools/release.py keygen --key-id wazuh-rules-release-2026-12 \
     --out wazuh-rules-release-2026-12.pem --not-after 2028-12-31T23:59:59Z
   ```

   It writes the private key (mode 0600) and prints the key's entry for `tools/release-keys.json`. With OpenSSL
   alone: `openssl genpkey -algorithm ed25519 -out key.pem` makes the private key, and
   `openssl pkey -in key.pem -pubout -outform DER | tail -c 32 | base64` prints the public key.
2. Add the entry to `tools/release-keys.json` through a pull request, and put the same public key in CoPilot's trust
   list. `tools/release.py bundle` refuses to sign with a key the file doesn't list, and CoPilot refuses a release
   signed by a key it doesn't trust.
3. In Settings → Environments, create the `release` environment and limit its deployment branches to `main`. Add the
   environment secret `WAZUH_RULES_RELEASE_SIGNING_KEY` (the whole PEM file) and the environment variable
   `WAZUH_RULES_RELEASE_KEY_ID` (`wazuh-rules-release-2026-12`).
4. Keep one offline copy of the private key and delete every other.

The next push to `main` publishes a release; so does running CI on `main` from the Actions tab.

To replace a key, make a new one and add it to `tools/release-keys.json` and CoPilot's trust list next to the old
one. Once a CoPilot release that trusts the new key is out, switch the secret and the variable: the next push to
`main` is signed with it. The commit already released can't be released again with the new key: a second, different
bundle with the same sequence is refused. A key that leaked leaves CoPilot's trust list and this file at once.
`not_after` ends a key's trust at that time, in CoPilot and in `tools/release.py`.

<p align="right">(<a href="#readme-top">back to top</a>)</p>

<!-- CONTACT -->
## Contact

SOCFortress - [![LinkedIn][linkedin-shield]][linkedin-url] - info@socfortress.co

<div align="center">
  <h2 align="center">Let SOCFortress Take Your Open Source SIEM to the Next Level</h3>
  <a href="https://www.socfortress.co/contact_form.html">
    <img src="images/Email%20Banner.png" alt="Banner">
  </a>


</div>

<p align="right">(<a href="#readme-top">back to top</a>)</p>

<!-- ACKNOWLEDGMENTS -->
## Acknowledgments

Security is best when we work together! Huge thank you to those supporting and those future supporters!

* [Wazuh Team](https://documentation.wazuh.com/current/index.html)
* [Taylor Walton](https://www.youtube.com/channel/UC4EUQtTxeC8wGrKRafI6pZg)
* [Juan Romero](https://github.com/juaromu)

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
[license-url]: https://socfortress.supportbench.net
[linkedin-shield]: https://img.shields.io/badge/Visit%20Us-www.socfortress.co-orange
[linkedin-url]: https://www.socfortress.co/

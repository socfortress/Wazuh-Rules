[<img src="../images/logo_orange.svg" align="right" width="100" height="100" />](https://www.socfortress.co/)

# Palo Alto Integration

> Custom Wazuh detection rules for Palo Alto Networks firewall syslogs.

## Prerequisites

- Forward Palo Alto syslogs to Wazuh. The supplied setup uses IETF format over TCP port 514.
- Ensure Wazuh's `paloalto` decoder is enabled. The rules use decoded fields such as `type`, `severity`, `threat_content_type`, `threat_id`, `source_address`, `destination_address`, and `device_name`.

## Detection Rules

The rules cover malware and command-and-control activity, vulnerability and phishing detections, high and critical IPS events, DNS tunneling and evasion, blocked URL categories, DLP, failed logins, anonymous locations, abnormal ports, and GlobalProtect VPN events.

Rule IDs `64501`–`64508` overwrite selected built-in Palo Alto rules. Custom rules use IDs `204200`–`204215`.

I created and tested these rules with my Palo Alto-to-Wazuh setup to make firewall and GlobalProtect events easier to triage in Wazuh.

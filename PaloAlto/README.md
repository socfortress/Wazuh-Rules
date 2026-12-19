[<img src="../images/logo_orange.svg" align="right" width="100" height="100" />](https://www.socfortress.co/)

# Palo Alto Integration

> Detections for Palo Alto threat, URL, data-filtering, system, and GlobalProtect logs.

## Prerequisites

Forward Palo Alto syslogs to the manager. The stock `paloalto` decoder must match them (parent rule `64500`). Field names below are the ones that decoder extracts: `type`, `threat_content_type`, `threat_id`, `action`, `category`, `severity`, `source_address`, `destination_address`, `destination_port`, `source_location`, `device_name`, `description`.

This pack does not overwrite stock rules `64501`–`64508`. Those IDs are not a severity ladder of eight rules: `64501` is informational or low, `64504` is critical, and `64506`–`64508` are children of the traffic rule `64505`. Overwriting them to level 0 would silence stock alerts, including dropped sessions.

## Detection Rules

| Rule ID | Detection | Level |
| --- | --- | ---: |
| 204200 | Parent. No alert. | 0 |
| 204201 | Command and control | 12 |
| 204202 | Spyware, virus, or WildFire | 10 |
| 204203 | Vulnerability exploit | 10 |
| 204204 | Phishing | 9 |
| 204205 | DNS tunneling or evasion | 12 |
| 204206 | Data filtering | 11 |
| 204207 | Blocked URL in a high-risk category | 7 |
| 204208 | Any blocked URL | 5 |
| 204209 | Failed system login (`description`) | 8 |
| 204210 | Source location Unknown | 8 |
| 204211 | Traffic to 4444, 5555, 6667, 9999, or 31337 | 7 |
| 204212 | GlobalProtect event | 3 |

`8443` is not treated as unusual. It is a normal alternate HTTPS port.

GlobalProtect success and failure are not split. The stock decoder's catch-all for that log type only extracts `type`, so a rule on `threat_id` would never fire. Rule `204212` alerts on the event. A finer split needs a decoder that extracts the GlobalProtect event id.

`<action>` is not a match. It sets an active-response action. These rules match the decoded `action` field instead.

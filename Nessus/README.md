[<img src="../images/logo_orange.svg" align="right" width="100" height="100" />](https://www.socfortress.co/)

# Nessus Integration

> Custom Wazuh rules for Nessus vulnerability findings emitted as newline-delimited JSON.

## Prerequisites

- Each finding is one JSON object with `host`, `plugin_name`, `risk_factor`, and `solution`.
- `risk_factor` is matched case-insensitively (`Critical` and `critical` both match).
- Wazuh monitors that log with `log_format` `json`.

```xml
<localfile>
  <log_format>json</log_format>
  <location>/var/ossec/logs/nessus/nessus.log</location>
</localfile>
```

## Detection Rules

| Rule ID | Detection | Level |
| --- | --- | ---: |
| 100010 | Nessus finding (any of critical, high, medium, low) | 3 |
| 100011 | Critical | 12 |
| 100012 | High | 10 |
| 100013 | Medium | 6 |
| 100014 | Low | 4 |

The parent rule requires `plugin_name` and `risk_factor`. A rule that matched every `decoded_as` json event would alert on unrelated JSON logs.

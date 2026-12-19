[<img src="../images/logo_orange.svg" align="right" width="100" height="100" />](https://www.socfortress.co/)

# Nessus Integration

> Custom Wazuh rules for Nessus vulnerability findings emitted as newline-delimited JSON.

## Prerequisites

- Nessus report findings are converted to JSON records containing `host`, `plugin_name`, `risk_factor`, and `solution`.
- Wazuh monitors the JSON log with `log_format` set to `json`. For the supplied workflow, the log path is `/var/ossec/logs/nessus/nessus.log`.

```xml
<localfile>
  <log_format>json</log_format>
  <location>/var/ossec/logs/nessus/nessus.log</location>
</localfile>
```

## Detection Rules

| Rule ID | Detection | Level |
| --- | --- | ---: |
| 100010 | Nessus vulnerability finding | 3 |
| 100011 | Critical risk factor | 12 |
| 100012 | High risk factor | 12 |
| 100013 | Medium risk factor | 6 |
| 100014 | Low risk factor | 4 |

I created and tested these rules with my Nessus-to-Wazuh setup. They help turn Nessus vulnerability findings into severity-based Wazuh alerts for triage.

[<img src="../images/logo_orange.svg" align="right" width="100" height="100" />](https://www.socfortress.co/)

# SOCFortress WAF

Rules for the [SOCFortress WAF](https://github.com/socfortress/waf-platform-public) (Caddy and Coraza with the OWASP
Core Rule Set): requests it blocked, attacks it detected in detection mode, the attack family, SSRF, high anomaly
scores and repeated blocks from one address. Decoder and rules were written against the messages the WAF's log
forwarder builds (`forwarder_service.py` in the `waf-admin-api` image, release 1.0.57) and run against Wazuh 4.14.1's
analysisd; they have not yet been tried on a live WAF.

## Setup

1. In the WAF admin UI, add a **log forwarder** of type **syslog**: the manager's address, a port, **TLS off**. The WAF
   sends plain TCP, one RFC 5424 message per line. With TLS on it frames each message with its length (RFC 5425), which
   Wazuh's syslog listener can't read; put a TLS-terminating relay such as stunnel in front of the manager if you need
   encryption. The HTTPS forwarder posts a JSON array, which Wazuh has no listener for.
2. On the manager, add a syslog listener to `ossec.conf` for the WAF's address, then restart the manager:

   ```xml
   <remote>
     <connection>syslog</connection>
     <port>514</port>
     <protocol>tcp</protocol>
     <allowed-ips>192.0.2.10/32</allowed-ips>
   </remote>
   ```

3. Press **Test** on the forwarder. Rule 205001 alerts when the WAF's test event arrives.

The forwarder sends every request the WAF logs, one message each, every 10 seconds in batches of 500. Requests that
matched nothing (`action` passed) stay at level 0: they reach `archives.json` if you log all events, never an alert.

A WAF forwarding the same file through a Wazuh agent works as well: the decoder takes the message with or without its
`<PRI>`.

## Rules

| Rule | Level | What |
|---|---|---|
| 205001 | 3 | The forwarder's test event |
| 205010 | 6 | A request blocked by a rule none of the families below names (CRS 920 protocol enforcement, for one) |
| 205011 | 4 | The same, in detection mode: the request went through |
| 205015 | 12 | Server-side request forgery: internal address, cloud metadata or a dangerous URI in a parameter (SOCFortress API rules 9300001-9300004), blocked or not |
| 205016 | 10 | JWT with an empty signature, `alg:none` (9300010) |
| 205020-205030 | 7-12 | Blocked, by family: remote command execution (CRS 932, level 12), PHP injection (933) and Java (944) 11, SQL injection (942), path traversal (930) and file inclusion (931) 9, cross-site scripting (941) 8, NodeJS and generic (934) 9, HTTP smuggling (921) 8, SOCFortress API rules (9300xxx) 10, scanners and bots (913) 7 |
| 205040-205050 | 4-8 | The same families in detection mode, 3 to 4 levels lower |
| 205060 | 10 | Detection mode, anomaly score 15 or more: an attack the WAF let through |
| 205061 | 10 | Blocked, anomaly score 25 or more: several families at once |
| 205070 | 10 | The same address blocked 5 times within 5 minutes; alerts again on every further 5 |
| 205071 | 12 | The same address blocked 20 more times within 5 minutes (the requests that raised 205070 aren't counted, so it fires on the 24th in all) |

A request that matched rules of several families ends on the first family in the file, which is the most dangerous
(command injection before SQL injection); `matched_rules` in the alert lists them all. The rules read every CRS rule that
matched (`matched_rules`), not only the first (`rule_id`).

The decoder (`waf_decoders.xml`) turns each key of the event into a field, and copies `client_ip` to `srcip`:

| Field | Example |
|---|---|
| `action` | `blocked`, `detected` or `passed` |
| `rule_id` | `942100`: the first CRS rule that matched |
| `severity` | `CRITICAL`: that rule's severity |
| `anomaly_score` | `10`: the CRS total |
| `matched_rules` | Every matched rule: `id`, `msg`, `target` (`ARGS:q`), `data`, `severity` |
| `method`, `uri`, `host` | The request |
| `site_id`, `transaction_id`, `event_id` | The WAF's own identifiers: `transaction_id` finds the request in the WAF's log viewer |

## Notes

- **Repeat alerts.** 205070 and 205071 have no `ignore`: Wazuh's `ignore` silences a rule for every address, so a second
  attacker within the minute would go unreported. A long flood therefore alerts every 5th request; level 10 and 12 are
  the ones to route to a ticket, not to a page.
- **Detection mode.** A site in detection mode logs `detected`, not `blocked`. 205060 and the `205040` family rules are
  the ones to watch there: the attack reached your application.
- **Source address.** `srcip` is the address the WAF resolved. Behind a load balancer or CDN, set the WAF's *Trusted
  proxy IPs* or every request comes from the proxy and 205070 counts them all together.
- **Active response.** `srcip` is set, so a Wazuh active response can block the address of 205070 or 205071 on the
  host in front of the WAF.

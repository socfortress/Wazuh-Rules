# MikroTik RouterOS

Rules for MikroTik routers running RouterOS 7: logins to the router, login failures and brute force, VPN and
WireGuard sessions, and configuration changes, with the ones a compromised router shows called out (an account
added, a firewall rule taken away, a script or schedule added, a proxy turned on, logging changed). Tested on
RouterOS 7.25.3 (a Cloud Hosted Router) with Wazuh 4.14.11; RouterOS 6 is not tested.

| Rule | Level | What |
|---|---|---|
| 204101 | 3 | Login to the router (Winbox, WebFig, SSH, Telnet, API, REST API) |
| 204102 | 3 | Logout |
| 204103 | 5 | Login failure |
| 204104 | 10 | 8 login failures from one address within 2 minutes (as Wazuh's sshd rule 5712), and again after every further 8 |
| 204105, 204106 | 3 | WireGuard peer connected, disconnected ([WGscript.rsc](WGscript.rsc)) |
| 204107, 204108 | 3 | VPN user logged in, logged out (PPP: L2TP, OpenVPN, PPTP, SSTP, PPPoE) |
| 204110 | 3 | A configuration change: what changed, by whom, from where, and the command |
| 204111 | 12 | A router account added |
| 204112 | 12 | A router account or group changed or removed (a password, a group, its policies, disabled) |
| 204113 | 10 | A VPN account (PPP secret) added |
| 204114 | 12 | A firewall filter or raw rule removed or disabled, IPv4 or IPv6 |
| 204115 | 7 | Another firewall rule change (filter, NAT, raw, mangle) |
| 204116 | 10 | A script or scheduled task added or changed |
| 204117 | 10 | The SOCKS or web proxy turned on or changed |
| 204118 | 10 | A logging action or logging rule changed or removed |

The decoders (`mikrotik_decoders.xml`) set `srcip`, `srcuser` (who made a change), `dstuser` (the account logged in,
or the account a change is about) and these fields:

| Field | Example |
|---|---|
| `mikrotik.change` | `filter rule removed`: what changed, in RouterOS's words |
| `mikrotik.actor` | `ssh-cmd:admin@192.0.2.10/action:24`: who made the change |
| `mikrotik.channel` | `ssh` (an SSH session), `ssh-cmd` (a command sent over SSH), `api` (the REST API), `console` |
| `mikrotik.command` | `/ip firewall filter remove *3`; empty for some changes, a password among them |
| `mikrotik.service` | `ssh`, `winbox`, `rest-api`: how someone logged in |
| `mikrotik.session` | `in` or `out` |
| `mikrotik.address` | The address a VPN user was given |
| `mikrotik.duration` | How long a VPN session lasted, in seconds |

## Setup

1. On the Wazuh manager, a syslog listener for your routers' addresses, in `/var/ossec/etc/ossec.conf`, then restart
   the manager (`systemctl restart wazuh-manager`):

   ```xml
   <remote>
     <connection>syslog</connection>
     <port>514</port>
     <protocol>udp</protocol>
     <allowed-ips>192.0.2.1/32</allowed-ips>
   </remote>
   ```

   A Wazuh agent can read the routers' log instead, from a file a syslog server such as rsyslog writes
   (`log_format` syslog).

2. On each router, send the log there (replace 192.0.2.5 with the manager's address):

   ```
   /system logging action add name=wazuh target=remote remote=192.0.2.5 remote-port=514 remote-log-format=syslog
   /system logging add topics=info action=wazuh
   /system logging add topics=error action=wazuh
   ```

   Both topics are needed: logins and configuration changes are `info`, login failures `system,error,critical`.
   The decoders also take RouterOS's `default` format and the topics in front of a message (`add-topics-string`).
   Leave the logging rules' `prefix` empty: Wazuh reads a prefix as the message's program name, and the decoders take
   only messages without one.

3. For WireGuard sessions (rules 204105 and 204106): RouterOS logs none of its own, so
   [WGscript.rsc](WGscript.rsc) checks the peers of one WireGuard interface every 30 seconds and logs a peer that
   connects or goes quiet for 3 minutes. Set `interfaceName` in it to your interface, upload it to the router and run
   `/import file-name=WGscript.rsc`. It runs with the `read`, `write`, `policy` and `test` policies: RouterOS keeps a
   scheduled script's global variables, which remember the peers online, only with `write` and `policy` too.

## What to know

- RouterOS splits a message longer than about 1000 characters: the first part of a long change (a long script, say)
  still alerts, without the end of its command; the parts after it aren't decoded.
- A change made through the REST API names `api:admin@::` as who made it, with no address: the address is in the
  `logged in from <address> via rest-api` login before it. RouterOS also logs `user admin logged in via api`, with no
  address, beside every REST API login: that line isn't decoded, so a login alerts once.
- In a test, RouterOS logged 4 of 9 SSH login attempts made within one second, so a fast burst can count for fewer
  failures than it had.

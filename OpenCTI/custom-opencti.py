#!/usr/bin/env python
# SOCFortress
# https://www.socfortress.co
# info@socfortress.co
#
# This program is free software; you can redistribute it
# and/or modify it under the terms of the GNU General Public
# License (version 2) as published by the FSF - Free Software
# Foundation.
#
# Looks up the file hash, public IPv4 address or domain name of a Wazuh alert in OpenCTI (6.0 or later), and sends
# Wazuh what OpenCTI knows about it (rule 100625), or why the lookup failed (rule 100624). See README.md.
import sys
import os
from socket import socket, AF_UNIX, SOCK_DGRAM
import requests
import json
import ipaddress
import re
pwd = os.path.dirname(os.path.dirname(os.path.realpath(__file__)))
socket_addr = '{0}/queue/sockets/queue'.format(pwd)

# OpenCTI Server Base URL
opencti_base_url = "http://your_opencti_instance/graphql"
# OpenCTI API token (your profile in OpenCTI, "API access"). Older copies of this script wanted "Bearer <token>" here:
# both forms work.
opencti_api_auth_key = "your_opencti_token"
# HTTPS: True checks OpenCTI's certificate with the system's CAs. Or give the path of the root CA's PEM file.
opencti_verify = True
# Seconds to wait for OpenCTI. integratord waits for each call it makes, so a call that never ends holds up every
# integration.
opencti_timeout = 10

opencti_token = opencti_api_auth_key.strip()
if opencti_token.lower().startswith("bearer "):
    opencti_token = opencti_token[len("bearer "):].strip()
# API - HTTP Headers
opencti_apicall_headers = {"Content-Type": "application/json", "Authorization": f"Bearer {opencti_token}",
                           "Accept": "*/*"}

# The observable, its author, markings, labels, external references and indicators. Filters are a FilterGroup, and
# objectLabel and objectMarking plain lists, since OpenCTI 6.0.
OPENCTI_QUERY = """
query StixCyberObservables($filters: FilterGroup) {
  stixCyberObservables(filters: $filters, first: 1) {
    edges {
      node {
        id
        standard_id
        entity_type
        parent_types
        spec_version
        created_at
        updated_at
        createdBy {
          ... on Identity {
            id
            standard_id
            entity_type
            parent_types
            spec_version
            identity_class
            name
            description
            roles
            contact_information
            x_opencti_aliases
            created
            modified
            objectLabel {
              id
              value
              color
            }
          }
          ... on Organization {
            x_opencti_organization_type
            x_opencti_reliability
          }
          ... on Individual {
            x_opencti_firstname
            x_opencti_lastname
          }
        }
        objectMarking {
          id
          standard_id
          entity_type
          definition_type
          definition
          created
          modified
          x_opencti_order
          x_opencti_color
        }
        objectLabel {
          id
          value
          color
        }
        externalReferences {
          edges {
            node {
              id
              standard_id
              entity_type
              source_name
              description
              url
              hash
              external_id
              created
              modified
              importFiles {
                edges {
                  node {
                    id
                    name
                    size
                    metaData {
                      mimetype
                      version
                    }
                  }
                }
              }
            }
          }
        }
        observable_value
        x_opencti_description
        x_opencti_score
        indicators {
          edges {
            node {
              id
              pattern
              pattern_type
            }
          }
        }
        ... on AutonomousSystem {
          number
          name
          rir
        }
        ... on Directory {
          path
          path_enc
          ctime
          mtime
          atime
        }
        ... on DomainName {
          value
        }
        ... on EmailAddr {
          value
          display_name
        }
        ... on EmailMessage {
          is_multipart
          attribute_date
          content_type
          message_id
          subject
          received_lines
          body
        }
        ... on Artifact {
          mime_type
          payload_bin
          url
          encryption_algorithm
          decryption_key
          hashes {
            algorithm
            hash
          }
          importFiles {
            edges {
              node {
                id
                name
                size
              }
            }
          }
        }
        ... on StixFile {
          extensions
          size
          name
          name_enc
          magic_number_hex
          mime_type
          ctime
          mtime
          atime
          x_opencti_additional_names
          hashes {
            algorithm
            hash
          }
        }
        ... on X509Certificate {
          is_self_signed
          version
          serial_number
          signature_algorithm
          issuer
          subject
          subject_public_key_algorithm
          subject_public_key_modulus
          subject_public_key_exponent
          validity_not_before
          validity_not_after
          hashes {
            algorithm
            hash
          }
          basic_constraints
          name_constraints
          policy_constraints
          key_usage
          extended_key_usage
          subject_key_identifier
          authority_key_identifier
          subject_alternative_name
          issuer_alternative_name
          subject_directory_attributes
          crl_distribution_points
          inhibit_any_policy
          private_key_usage_period_not_before
          private_key_usage_period_not_after
          certificate_policies
          policy_mappings
        }
        ... on IPv4Addr {
          value
        }
        ... on IPv6Addr {
          value
        }
        ... on MacAddr {
          value
        }
        ... on Mutex {
          name
        }
        ... on NetworkTraffic {
          extensions
          start
          end
          is_active
          src_port
          dst_port
          protocols
          src_byte_count
          dst_byte_count
          src_packets
          dst_packets
        }
        ... on Process {
          extensions
          is_hidden
          pid
          created_time
          cwd
          command_line
          environment_variables
        }
        ... on Software {
          name
          cpe
          swid
          languages
          vendor
          version
        }
        ... on Url {
          value
        }
        ... on UserAccount {
          extensions
          user_id
          credential
          account_login
          account_type
          display_name
          is_service_account
          is_privileged
          can_escalate_privs
          is_disabled
          account_created
          account_expires
          credential_last_changed
          account_first_login
          account_last_login
        }
        ... on WindowsRegistryKey {
          attribute_key
          modified_time
          number_of_subkeys
        }
        ... on WindowsRegistryValueType {
          name
          data
          data_type
        }
        ... on CryptographicKey {
          value
        }
        ... on CryptocurrencyWallet {
          value
        }
        ... on Hostname {
          value
        }
        ... on Text {
          value
        }
        ... on UserAgent {
          value
        }
        importFiles {
          edges {
            node {
              id
              name
              size
              metaData {
                mimetype
                version
              }
            }
          }
        }
      }
    }
  }
}
"""


def send_event(msg, agent = None):
    if not agent or agent["id"] == "000":
        string = '1:opencti:{0}'.format(json.dumps(msg))
    else:
        string = '1:[{0}] ({1}) {2}->opencti:{3}'.format(agent["id"], agent["name"], agent["ip"] if "ip" in agent else "any", json.dumps(msg))
    sock = socket(AF_UNIX, SOCK_DGRAM)
    sock.connect(socket_addr)
    sock.send(string.encode())
    sock.close()


def get(value, *path):
    """value[path[0]][path[1]]..., or None when one of them is missing."""
    for key in path:
        if isinstance(value, dict):
            value = value.get(key)
        elif isinstance(value, list) and isinstance(key, int) and -len(value) <= key < len(value):
            value = value[key]
        else:
            return None
    return value


def send_error(message):
    """Tells Wazuh the lookup failed (rule 100624), and stops."""
    send_event({"opencti": {"error": message}, "integration": "opencti"}, alert.get("agent"))
    sys.exit()


def lookup(key, value):
    """Asks OpenCTI for an observable whose filter key `key` is `value`, and sends Wazuh the one it finds (rule 100625).
    Sends nothing when OpenCTI knows none, and an error (rule 100624) when the call fails."""
    body = {"query": OPENCTI_QUERY,
            "variables": {"filters": {"mode": "and", "filters": [{"key": key, "values": [value]}], "filterGroups": []}}}
    try:
        response = requests.post(opencti_base_url, headers=opencti_apicall_headers, json=body, verify=opencti_verify,
                                 timeout=opencti_timeout)
    except requests.exceptions.SSLError:
        send_error('TLS Error connecting to OpenCTI API')
    except requests.exceptions.ConnectionError:
        send_error('Connection Error to OpenCTI API')
    except requests.exceptions.Timeout:
        send_error('Timeout calling OpenCTI API')
    except requests.exceptions.RequestException:
        send_error('Error calling OpenCTI API')
    try:
        answer = response.json()
    except ValueError:
        send_error('OpenCTI API answered HTTP %d, not JSON' % response.status_code)
    edges = get(answer, "data", "stixCyberObservables", "edges")
    if not isinstance(edges, list):
        # OpenCTI refuses a call (a wrong token, a query or filter key it doesn't know) with HTTP 200, "errors" and no
        # "data".
        code = get(answer, "errors", 0, "extensions", "code")
        reason = get(answer, "errors", 0, "message")
        if isinstance(code, str) or isinstance(reason, str):
            detail = ": ".join(part for part in (code, reason) if isinstance(part, str))
            send_error('OpenCTI API refused the call: %s' % " ".join(detail.split())[:300])
        send_error('OpenCTI API answered HTTP %d without data' % response.status_code)
    if not edges:
        sys.exit()
    node = get(edges, 0, "node")
    if not isinstance(node, dict):
        send_error('OpenCTI API answered without the observable')
    send_event({"opencti": node, "integration": "opencti"}, alert.get("agent"))


def sha256_in(hashes):
    """The SHA-256 in Sysmon's "SHA1=...,MD5=...,SHA256=...,IMPHASH=..." or in FIM's sha256_after, else None."""
    match = re.search(r'\b[0-9A-Fa-f]{64}\b', hashes) if isinstance(hashes, str) else None
    return match.group(0) if match else None


def public_ipv4(address):
    """The address if it is a public IPv4 address, else None."""
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        return None
    return address if ip.version == 4 and ip.is_global else None


# Read the alert file
alert_file = open(sys.argv[1])
alert = json.loads(alert_file.read())
alert_file.close()
## Extract Sysmon for Windows/Sysmon for Linux and Sysmon Event ID
event_source = get(alert, "rule", "groups", 0)
event_type = get(alert, "rule", "groups", 2)
key, value = "value", None
if event_source == 'windows':
    eventdata = get(alert, "data", "win", "eventdata")
    if event_type in ('sysmon_event1', 'sysmon_event6', 'sysmon_event7', 'sysmon_event_15', 'sysmon_event_23',
                      'sysmon_event_24', 'sysmon_event_25'):
        # Event 15 calls its field "hash".
        key, value = "hashes.SHA-256", sha256_in(get(eventdata, "hashes") or get(eventdata, "hash"))
    elif event_type == 'sysmon_event3':
        value = public_ipv4(get(eventdata, "destinationIp"))
    elif event_type == 'sysmon_event_22':
        value = get(eventdata, "queryName")
elif event_source == 'linux' and event_type == 'sysmon_event3':
    value = public_ipv4(get(alert, "data", "eventdata", "DestinationIp"))
elif event_source == 'ossec' and event_type == 'syscheck_entry_added':
    key, value = "hashes.SHA-256", sha256_in(get(alert, "syscheck", "sha256_after"))
if isinstance(value, str) and value.strip():
    lookup(key, value.strip())

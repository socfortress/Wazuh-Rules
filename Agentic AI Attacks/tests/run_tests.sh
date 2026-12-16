#!/usr/bin/env bash
# Tests the Agentic AI Attacks rules in a throwaway local wazuh-manager container. It touches no live manager.
#
#   bash "Agentic AI Attacks/tests/run_tests.sh" --upstream /path/to/agentic-attack-detections [--image IMAGE] [--keep]
#
# 1. Starts IMAGE (default wazuh/wazuh-manager:4.14.11) with no published ports.
# 2. Installs every *.xml of this repository the way wazuh_socfortress_rules.sh does (flattened into etc/rules, its
#    decoder files moved to etc/decoders), adds the two lines Auditd/README.md adds to the image's <ruleset> (Wazuh's
#    own auditd decoders and rules excluded), and archives every event.
# 3. Fails if wazuh-analysisd -t prints anything about the 210000-213999 rules or their files.
# 4. Runs tests/cases.py: the upstream Sigma fixtures and the hand-written cases.
#
# Requires: docker, python3 with PyYAML and pySigma (tools/requirements.txt), openssl.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO="$(cd "$HERE/../.." && pwd)"
IMAGE="wazuh/wazuh-manager:4.14.11"
UPSTREAM=""
KEEP=0
PYTHON="${PYTHON:-python3}"

while [ $# -gt 0 ]; do
  case "$1" in
    --upstream) UPSTREAM="$2"; shift 2 ;;
    --image) IMAGE="$2"; shift 2 ;;
    --keep) KEEP=1; shift ;;
    -h|--help) sed -n '2,13p' "$0"; exit 0 ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
done
[ -n "$UPSTREAM" ] && [ -d "$UPSTREAM/tests/sigma/fixtures" ] || { echo "--upstream must be an agentic-attack-detections clone" >&2; exit 2; }
command -v docker >/dev/null && command -v openssl >/dev/null || { echo "docker and openssl are required" >&2; exit 2; }

NAME="wazuh-agentic-ai-test-$$"
API_PW="Tst$(openssl rand -hex 12)a.A1*"   # the manager image wants upper, lower, digit and symbol characters
STAGE="$(mktemp -d)"
cleanup() {
  rm -rf "$STAGE"
  if [ "$KEEP" -eq 1 ]; then echo "[*] keeping container $NAME (remove with: docker rm -f $NAME)"; else docker rm -f "$NAME" >/dev/null 2>&1 || true; fi
}
trap cleanup EXIT
in_c() { docker exec "$NAME" "$@"; }
wait_api() {  # the image's first-boot setup is done once the API answers; restarting earlier races it
  local r
  for _ in $(seq 1 60); do
    r="$(docker exec -e "PW=$API_PW" "$NAME" sh -c \
      'curl -sk -u "wazuh-wui:$PW" -X POST "https://localhost:55000/security/user/authenticate?raw=true"' 2>/dev/null || true)"
    case "$r" in ey*) return 0 ;; esac
    sleep 5
  done
  echo "manager API did not come up" >&2
  return 1
}
wait_analysisd() {
  for _ in $(seq 1 30); do
    in_c sh -c '/var/ossec/bin/wazuh-control status 2>/dev/null | grep -q "wazuh-analysisd is running"' && return 0
    sleep 2
  done
  echo "wazuh-analysisd is not running" >&2
  return 1
}

echo "[*] starting $IMAGE as $NAME"
docker run -d --name "$NAME" --hostname "$NAME" -e API_USERNAME=wazuh-wui -e "API_PASSWORD=$API_PW" \
  -e INDEXER_URL=https://127.0.0.1:9200 -e INDEXER_USERNAME=admin -e INDEXER_PASSWORD=admin \
  -e FILEBEAT_SSL_VERIFICATION_MODE=none "$IMAGE" >/dev/null
wait_api
in_c /var/ossec/bin/wazuh-control info | grep WAZUH_VERSION

echo "[*] installing the repository's XML files the way wazuh_socfortress_rules.sh does"
( cd "$REPO" && find . -name '*xml' -not -path './.git/*' -print0 | while IFS= read -r -d '' f; do cp "$f" "$STAGE/"; done )
in_c sh -c 'rm -f /var/ossec/etc/rules/*.xml'
docker cp "$STAGE/." "$NAME:/var/ossec/etc/rules/"
for d in decoder-linux-sysmon.xml yara_decoders.xml auditd_decoders.xml naxsi-opnsense_decoders.xml maltrail_decoders.xml decoder-manager-logs.xml; do
  in_c sh -c "if [ -f /var/ossec/etc/rules/$d ]; then mv /var/ossec/etc/rules/$d /var/ossec/etc/decoders/; fi"
done
in_c sh -c 'chown wazuh:wazuh /var/ossec/etc/rules/* /var/ossec/etc/decoders/*; chmod 660 /var/ossec/etc/rules/* /var/ossec/etc/decoders/*'

echo "[*] excluding Wazuh's own auditd decoders and rules in the image's <ruleset>, as Auditd/README.md says"
docker exec -i "$NAME" /var/ossec/framework/python/bin/python3 -I - <<'PY'
import re
p = "/var/ossec/etc/ossec.conf"
s = open(p).read()
# The two lines Auditd/README.md adds to the manager's <ruleset>, whose other lines stay (Wazuh's own lists among
# them). They go after the stock rule folder, indented like it: Wazuh reads every exclusion before the folders.
EXCLUDE = ["<decoder_exclude>ruleset/decoders/0040-auditd_decoders.xml</decoder_exclude>",
           "<rule_exclude>0365-auditd_rules.xml</rule_exclude>"]
blocks = re.findall(r"<ruleset>.*?</ruleset>", s, flags=re.S)
assert len(blocks) == 1, "expected one <ruleset> block, found %d" % len(blocks)
assert not any(e in blocks[0] for e in EXCLUDE), "the image's <ruleset> already excludes the auditd files"
s2, n = re.subn(r"^([ \t]*)<rule_dir>ruleset/rules</rule_dir>[ \t]*$",
                lambda m: m.group(0) + "".join("\n" + m.group(1) + e for e in EXCLUDE), s, count=1, flags=re.M)
assert n == 1, "<rule_dir>ruleset/rules</rule_dir> not found"
# Test-only: no vulnerability detection. Its feed download fills several GB of the container in minutes.
s2 = re.sub(r"(<vulnerability-detection>\s*<enabled>)yes(</enabled>)", r"\1no\2", s2)
open(p, "w").write(s2)
PY
# Test-only: archive every event (inject.py reads verdicts from archives.json), and drop what the vulnerability
# feed download wrote during the image's first boot.
in_c sed -i 's#<logall_json>no</logall_json>#<logall_json>yes</logall_json>#' /var/ossec/etc/ossec.conf
in_c sh -c 'rm -rf /var/ossec/tmp/*'

echo "[*] wazuh-analysisd -t: messages about these rules (expect none)"
in_c sh -c '/var/ossec/bin/wazuh-analysisd -t > /tmp/analysisd-t.log 2>&1' || { in_c cat /tmp/analysisd-t.log; exit 1; }
if in_c grep -E 'agentic_ai|\b21[0-3][0-9]{3}\b' /tmp/analysisd-t.log; then echo "analysisd reported problems with these rules" >&2; exit 1; fi
echo "    (none)"
in_c sh -c ': > /var/ossec/logs/ossec.log; /var/ossec/bin/wazuh-control restart >/dev/null 2>&1' || true
wait_analysisd

STATUS=0
"$PYTHON" -I "$HERE/cases.py" --container "$NAME" --upstream "$UPSTREAM" || STATUS=$?

echo "[*] runtime warnings that name these rules or their MITRE IDs (expect none)"
in_c sh -c 'grep -E "WARNING|ERROR" /var/ossec/logs/ossec.log | grep -E "\b21[0-3][0-9]{3}\b|T1588\.007|T1685|T1699" || echo "    (none)"'
exit $STATUS

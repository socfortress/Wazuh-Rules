#!/usr/bin/env bash
# Tests the 202000-202799, Endpoint Threats, NemesIIS, MikroTik, Windows Sigma, MISP, OpenCTI, AbuseIPDB, Defender for
# Endpoint, YARA, Sysmon config reload and Sysmon Events 6, 16-25 and 29 rules, the Sysmon Event 7 exclusions, Windows
# PowerShell's 100534 and 100550, and the rules that read CDB lists (100543, 102503, 200120, 200204; tests/README.md
# lists their files and ranges) in a throwaway local wazuh-manager container, never a live one.
#
#   bash tests/run_tests.sh [--image IMAGE] [--keep] [--phase NAME ...]
#
# 1. Starts IMAGE (default wazuh/wazuh-manager:4.14.11) with no published ports.
# 2. Installs every *.xml of this repository the way wazuh_socfortress_rules.sh does (flattened into etc/rules, its
#    decoder files moved to etc/decoders), adds the two lines Auditd/README.md adds to the image's <ruleset> (Wazuh's
#    own auditd decoders and rules excluded), then the CDB lists with the installer's own install_lists, run three
#    times (the others must keep a list the manager changed, write nothing through a link and leave ossec.conf as it
#    was), and archives every event.
# 3. Fails if wazuh-analysisd -t prints anything about these rules, or anything about the whole ruleset that
#    tests/analysisd_known.txt doesn't list (checked on the default image only).
# 4. Runs tests/cases.py.
#
# Requires: docker, python3, openssl. The image's vulnerability-detection feed download is turned off before it can
# fill the disk (several GB within minutes otherwise).
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO="$(cd "$HERE/.." && pwd)"
DEFAULT_IMAGE="wazuh/wazuh-manager:4.14.11"
IMAGE="$DEFAULT_IMAGE"
KEEP=0
PHASES=()
PYTHON="${PYTHON:-python3}"
# The rules under test, for the analysisd -t and runtime-warning checks.
RULES_RE='\b(202[0-7][0-9]{2}|203[0-3][0-9]{2}|204[0-9]{3}|30000[1-7]|10062[0-5]|10920[3-58]|109212|11610[1-6]|11710[1-6]|12110[1-3]|121201|1281[0-9]{2}|9001(2[3-9]|3[0-9]|4[0-5]|69|7[0-9]|8[0-6])|100534|100543|100550|100651|102503|1090(0[0-5]|1[0-6])|200070|20010[0-3]|200120|200204|20064[01])\b'

while [ $# -gt 0 ]; do
  case "$1" in
    --image) IMAGE="$2"; shift 2 ;;
    --keep) KEEP=1; shift ;;
    --phase) PHASES+=(--phase "$2"); shift 2 ;;
    -h|--help) sed -n '2,20p' "$0"; exit 0 ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
done
command -v docker >/dev/null && command -v openssl >/dev/null || { echo "docker and openssl are required" >&2; exit 2; }

NAME="wazuh-rules-test-$$"
API_PW="Tst$(openssl rand -hex 12)a.A1*"   # the manager image wants upper, lower, digit and symbol characters
STAGE="$(mktemp -d)"
WORK="$(mktemp -d)"
cleanup() {
  rm -rf "$STAGE" "$WORK"
  if [ "$KEEP" -eq 1 ]; then echo "[*] keeping container $NAME (remove with: docker rm -fv $NAME)"; else docker rm -fv "$NAME" >/dev/null 2>&1 || true; fi
}
trap cleanup EXIT
in_c() { docker exec "$NAME" "$@"; }
wait_api() {  # the image's first-boot setup is done once the API answers; restarting earlier races it
  local r
  # Once this script has killed wazuh-modulesd (below), the 4.14 API refuses every login with error 1017: "Some Wazuh
  # daemons are not ready yet in node ... (wazuh-modulesd->failed)", or "->stopped". That answer, with modulesd the
  # only daemon down, also means first boot is done: the image sets the API password before it starts Wazuh.
  local only_modulesd_down='not ready yet in node [^(]*\(wazuh-modulesd->[a-z]+\)'
  for _ in $(seq 1 60); do
    r="$(docker exec -e "PW=$API_PW" "$NAME" sh -c \
      'curl -sk -u "wazuh-wui:$PW" -X POST "https://localhost:55000/security/user/authenticate?raw=true"' 2>/dev/null || true)"
    case "$r" in ey*) return 0 ;; esac
    [[ $r =~ $only_modulesd_down ]] && return 0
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
# Stop the vulnerability feed download as soon as modulesd exists; the restart below brings it back with it disabled.
for _ in $(seq 1 30); do
  if in_c pgrep -x wazuh-modulesd >/dev/null 2>&1; then in_c pkill -x wazuh-modulesd || true; break; fi
  sleep 2
done
wait_api
in_c /var/ossec/bin/wazuh-control info | grep WAZUH_VERSION

echo "[*] installing the repository's XML files the way wazuh_socfortress_rules.sh does"
( cd "$REPO" && find . -name '*xml' -not -path './.git/*' -print0 | while IFS= read -r -d '' f; do cp "$f" "$STAGE/"; done )
in_c sh -c 'rm -f /var/ossec/etc/rules/*.xml'
docker cp "$STAGE/." "$NAME:/var/ossec/etc/rules/"
for d in decoder-linux-sysmon.xml yara_decoders.xml auditd_decoders.xml naxsi-opnsense_decoders.xml maltrail_decoders.xml decoder-manager-logs.xml mikrotik_decoders.xml waf_decoders.xml; do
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
in_c grep -n -E '<(decoder|rule)_exclude>' /var/ossec/etc/ossec.conf | sed 's/^/    /'
echo "[*] installing the CDB lists with wazuh_socfortress_rules.sh's install_lists"
# The repository as the installer clones it, without .git (COPYFILE_DISABLE and --no-xattrs keep macOS metadata out).
in_c mkdir -p /tmp/Wazuh-Rules
( cd "$REPO" && COPYFILE_DISABLE=1 tar --no-xattrs --exclude=.git -cf - . ) \
  | docker exec -i "$NAME" tar --warning=no-unknown-keyword -xf - -C /tmp/Wazuh-Rules
run_install_lists() { in_c bash -c 'source /tmp/Wazuh-Rules/wazuh_socfortress_rules.sh && install_lists /tmp/Wazuh-Rules'; }
run_install_lists | sed 's/^/    /'
in_c grep -n '<list>' /var/ossec/etc/ossec.conf | sed 's/^/    /'
echo "[*] install_lists again, with a line of the manager's own in bash_profile: it keeps that list, and ossec.conf"
CONF_SUM="$(in_c sha256sum /var/ossec/etc/ossec.conf)"
in_c sh -c 'echo "/root/.zshrc:" >> /var/ossec/etc/lists/bash_profile'
AGAIN="$(run_install_lists)"
printf '%s\n' "$AGAIN" | sed 's/^/    /'
in_c grep -qx '/root/.zshrc:' /var/ossec/etc/lists/bash_profile || { echo "install_lists replaced a list the manager changed" >&2; exit 1; }
case "$AGAIN" in *"Kept /var/ossec/etc/lists/bash_profile"*) ;; *) echo "install_lists didn't say it kept bash_profile" >&2; exit 1 ;; esac
[ "$(in_c sha256sum /var/ossec/etc/ossec.conf)" = "$CONF_SUM" ] || { echo "a second install_lists changed ossec.conf" >&2; exit 1; }
in_c cp /tmp/Wazuh-Rules/Auditd/bash_profile /var/ossec/etc/lists/bash_profile  # the cases read the repository's lists
echo "[*] install_lists with a link where common-ports goes: it keeps the link and writes nothing through it"
in_c sh -c 'mv /var/ossec/etc/lists/common-ports /tmp/common-ports && ln -s /tmp/linked-list /var/ossec/etc/lists/common-ports'
LINKED="$(run_install_lists)"
printf '%s\n' "$LINKED" | sed 's/^/    /'
if in_c test -e /tmp/linked-list; then echo "install_lists wrote through a link" >&2; exit 1; fi
case "$LINKED" in *"Kept /var/ossec/etc/lists/common-ports, a symbolic link"*) ;; *) echo "install_lists didn't say it kept the link" >&2; exit 1 ;; esac
[ "$(in_c sha256sum /var/ossec/etc/ossec.conf)" = "$CONF_SUM" ] || { echo "install_lists changed ossec.conf" >&2; exit 1; }
in_c sh -c 'rm /var/ossec/etc/lists/common-ports && mv /tmp/common-ports /var/ossec/etc/lists/common-ports'

# Test-only: archive every event (inject.py reads verdicts from archives.json), and drop what the vulnerability
# feed download wrote during the image's first boot.
in_c sed -i 's#<logall_json>no</logall_json>#<logall_json>yes</logall_json>#' /var/ossec/etc/ossec.conf
in_c sh -c 'rm -rf /var/ossec/tmp/*'

echo "[*] wazuh-analysisd -t: messages about these rules (expect none)"
in_c sh -c '/var/ossec/bin/wazuh-analysisd -t > /tmp/analysisd-t.log 2>&1' || { in_c cat /tmp/analysisd-t.log; exit 1; }
if in_c grep -E "$RULES_RE" /tmp/analysisd-t.log; then echo "analysisd reported problems with these rules" >&2; exit 1; fi
echo "    (none)"

echo "[*] wazuh-analysisd -t: messages about the whole ruleset that tests/analysisd_known.txt doesn't list (expect none)"
# Messages about the host rather than the ruleset are left out: GitHub's runners don't let analysisd raise its file
# descriptor limit, Docker Desktop does.
HOST_RE='Could not set resource limit for file descriptors'
in_c cat /tmp/analysisd-t.log | { grep -E 'WARNING|ERROR|CRITICAL' || true; } | { grep -vE "$HOST_RE" || true; } \
  | sed -E 's#^[0-9]{4}/[0-9]{2}/[0-9]{2} [0-9:]{8} ##' | LC_ALL=C sort -u > "$WORK/now"
{ grep -vE '^(#|$)' "$HERE/analysisd_known.txt" || true; } | LC_ALL=C sort -u > "$WORK/known"
NEW="$(LC_ALL=C comm -23 "$WORK/now" "$WORK/known")"
GONE="$(LC_ALL=C comm -13 "$WORK/now" "$WORK/known")"
[ -z "$NEW" ] || printf '%s\n' "new (fix them, or list them in tests/analysisd_known.txt):" "$NEW"
[ -z "$GONE" ] || printf '%s\n' "no longer printed (take them out of tests/analysisd_known.txt):" "$GONE"
if [ -n "$NEW$GONE" ]; then
  if [ "$IMAGE" = "$DEFAULT_IMAGE" ]; then echo "analysisd's messages changed" >&2; exit 1; fi
  echo "    (not enforced: tests/analysisd_known.txt is for $DEFAULT_IMAGE)"
else
  echo "    (none)"
fi
in_c sh -c ': > /var/ossec/logs/ossec.log; /var/ossec/bin/wazuh-control restart >/dev/null 2>&1' || true
wait_analysisd

STATUS=0
"$PYTHON" -I "$HERE/cases.py" --container "$NAME" "${PHASES[@]+"${PHASES[@]}"}" || STATUS=$?

echo "[*] runtime warnings that name these rules (expect none)"
in_c sh -c "grep -E 'WARNING|ERROR' /var/ossec/logs/ossec.log | grep -E '$RULES_RE' || echo '    (none)'"
exit $STATUS

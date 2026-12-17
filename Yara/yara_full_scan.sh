#!/bin/bash
# This program is free software; you can redistribute it
# and/or modify it under the terms of the GNU General Public
# License (version 2) as published by the FSF - Free Software
# Foundation.

# Scans files with YARA and appends a line to the Wazuh agent's active-responses.log for each match, error and
# warning, which the Yara pack's rules alert on:
#   wazuh-yara: info: RULE [METADATA] FILE   a match (rule 200103); METADATA is empty for a rule without a meta section
#   wazuh-yara: error: MESSAGE               YARA couldn't load the ruleset, or scan a file (rule 200101)
#   wazuh-yara: warning: FILE: MESSAGE       a YARA warning, such as too many matches for a string (rule 200102)
# Run it from root's crontab. It exits 1 when YARA or the compiled ruleset can't be used, after logging why.

#------------------------- Set Memory Limit (KB)-------------------------#
ulimit -v 128000
#------------------------- Aadjust IFS to read files -------------------------#
SAVEIFS=$IFS
IFS=$(echo -en "\n\b")
# Static active response parameters
LOCAL=`dirname $0`
#------------------------- Folders to scan. Modify array as required -------------------------#
folders_to_scan=( "/home/" "/root/" "/opt/" )

#------------------------- Files extensions to scan. Modify array as required -------------------------#
file_extenstions_to_scan=( ".sh" ".bin" ".js" )
#------------------------- YARA, and the ruleset compiled with its yarac -------------------------#
YARA="/usr/bin/yara"
RULES="/usr/share/yara/yara_base_ruleset_compiled.yar"
#------------------------- Active Response Log File -------------------------#

LOG_FILE="/var/ossec/logs/active-responses.log"
# YARA prints its error 4 only as a number: it couldn't map the file, such as one larger than the memory limit above
NOT_MAPPED="could not map the file into memory (YARA error 4), as when it is larger than the script's ulimit -v"

# log LEVEL MESSAGE: one line for the Wazuh agent to send
log() {
  printf 'wazuh-yara: %s: %s\n' "$1" "$2" >> "${LOG_FILE}"
}

STDERR=$(mktemp) || { log error "nothing was scanned: cannot create a temporary file"; exit 1; }
trap 'rm -f "$STDERR"' EXIT

# scan FILE: a line per match, and a line per error or warning YARA writes about the file, which names it
scan() {
  local output line
  output=$("$YARA" -C -r -f -m "$RULES" "$1" 2>"$STDERR")
  if [[ $output != "" ]]
  then
      # Iterate every detected rule and append it to the LOG_FILE
      while read -r line; do
          log info "$line"
      done <<< "$output"
  fi
  while read -r line; do
      case "$line" in
          "") ;;
          "warning: "*) log warning "$1: ${line#warning: }" ;;
          "error scanning $1: error: 4") log error "$1: $NOT_MAPPED" ;;
          "error scanning $1: "*) log error "$1: ${line#"error scanning $1: "}" ;;
          "error: "*) log error "$1: ${line#error: }" ;;
          *) log error "$1: $line" ;;
      esac
  done < "$STDERR"
}

#------------------------- Main workflow --------------------------#

# Load the ruleset before scanning, so a missing one, or one yarac didn't compile, is one error and not one per file
if [[ ! -x $YARA ]]; then
  log error "nothing was scanned: $YARA not found"
  exit 1
fi
if ! loaded=$("$YARA" -C "$RULES" /dev/null 2>&1); then
  log error "nothing was scanned: cannot load the compiled ruleset $RULES: ${loaded//$'\n'/ }"
  exit 1
fi

# Execute YARA scan on home folder and subfolders
for f in "${folders_to_scan[@]}"
do
  for f1 in $( find $f -type f); do
    scan "$f1"
  done
done
# Execute YARA scan on files types, all locations
for e in "${file_extenstions_to_scan[@]}"
do
  for f1 in $( find / -type f | grep -F $e ); do
    scan "$f1"
  done
done
IFS=$SAVEIFS
exit 0

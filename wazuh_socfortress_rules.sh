#!/bin/bash
# Installs the SOCFortress ruleset on a Wazuh manager. etc/rules and etc/decoders are backed up first; if the new
# files fail wazuh-analysisd -t, the restart or the health check, the backup is put back and the script exits 1.
PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin

# Default configuration
SKIP_CONFIRMATION=false
DEBUG=false
ADDED_FILES=()
RUNNING_BEFORE=()

# Function to print usage information
usage() {
    echo "Usage: $0 [OPTIONS]"
    echo "Configure Wazuh with SOCFortress ruleset"
    echo ""
    echo "Options:"
    echo "  -y, --yes         Skip confirmation prompt"
    echo "  -d, --debug       Print each command as it runs (set -x)"
    echo "  -h, --help        Display this help message"
}

# Parse command line arguments
parse_args() {
    while [[ $# -gt 0 ]]; do
        case $1 in
            -y|--yes)
                SKIP_CONFIRMATION=true
                ;;
            -d|--debug)
                DEBUG=true
                ;;
            -h|--help)
                usage
                exit 0
                ;;
            *)
                echo "Unknown option: $1"
                usage
                exit 1
                ;;
        esac
        shift
    done
}

# Logger function for consistent output formatting
logger() {
    local now
    now=$(date +'%m/%d/%Y %H:%M:%S')
    local mtype="INFO:"
    local message="$1"

    if [[ "$1" == "-e" ]]; then
        mtype="ERROR:"
        message="$2"
    elif [[ "$1" == "-w" ]]; then
        mtype="WARNING:"
        message="$2"
    fi

    echo "$now $mtype $message"
}

# Determine package manager. Its name is the output, so the error goes to stderr.
detect_package_manager() {
    if command -v yum &>/dev/null; then
        echo "yum"
    elif command -v zypper &>/dev/null; then
        echo "zypper"
    elif command -v apt-get &>/dev/null; then
        echo "apt-get"
    else
        logger -e "Unable to determine package manager. Exiting." >&2
        return 1
    fi
}

# Check for required dependencies
check_dependencies() {
    if ! command -v git &>/dev/null; then
        logger -e "git package could not be found. Please install with $SYS_TYPE install git."
        exit 1
    fi
    logger "Git package found. Continuing..."
}

# Check that the Wazuh manager is installed
check_manager() {
    local is_installed=false
    case "$SYS_TYPE" in
        yum|zypper)
            rpm -qa | grep -q wazuh-manager && is_installed=true
            ;;
        apt-get)
            apt list --installed 2>/dev/null | grep -q wazuh-manager && is_installed=true
            ;;
    esac

    if [[ "$is_installed" != "true" ]]; then
        logger -e "Wazuh-Manager software could not be found or is not installed"
        return 1
    fi
}

# Restart the Wazuh manager: with systemctl where systemd runs the host (an installed systemctl alone doesn't mean
# that, in a container for one), else with wazuh-control, which is what the init scripts run
restart_manager() {
    if [[ -d /run/systemd/system ]] && command -v systemctl &>/dev/null; then
        logger "Restarting wazuh-manager using systemd..."
        systemctl restart wazuh-manager.service
    else
        logger "Restarting wazuh-manager using wazuh-control..."
        /var/ossec/bin/wazuh-control restart
    fi
    local status=$?

    if [[ $status -ne 0 ]]; then
        logger -e "Wazuh-manager could not be restarted. Please check /var/ossec/logs/ossec.log for details."
        return 1
    fi
    logger "Wazuh-manager restarted successfully"
}

# The manager's daemons that wazuh-control reports running, one per line
running_daemons() {
    /var/ossec/bin/wazuh-control status 2>/dev/null | sed -n 's/^\([^ ]*\) is running.*/\1/p'
}

# Perform health check on Wazuh manager, after the restart: wazuh-analysisd, which loads the rules, and every daemon
# that ran before the install must be running. Daemons a manager doesn't use (clusterd, maild, ...) report "not
# running" whatever the rules, so they count only if they ran before.
health_check() {
    local running daemon missing=()

    logger "Performing a health check"

    # Wait for service to fully start
    sleep 20

    running="$(running_daemons)"
    for daemon in wazuh-analysisd "${RUNNING_BEFORE[@]}"; do
        if ! grep -qxF -- "$daemon" <<<"$running" && [[ " ${missing[*]} " != *" $daemon "* ]]; then
            missing+=("$daemon")
        fi
    done

    if [[ ${#missing[@]} -gt 0 ]]; then
        logger -e "Wazuh-Manager Service is not healthy: not running after the restart: ${missing[*]}. Please check /var/ossec/logs/ossec.log for details."
        return 1
    fi
    logger "Wazuh-Manager Service is healthy. Thanks for checking us out :)"
    logger "Get started with our free-for-life tier here: https://www.socfortress.co/trial.html Happy Defending!"
}

# Back up etc/rules and etc/decoders, with their owners and modes, into a new directory only root can open. It is
# kept after the run.
backup_files() {
    local dir

    if ! BACKUP_DIR="$(mktemp -d /tmp/wazuh_rules_backup.XXXXXX)"; then
        logger -e "Could not create a directory in /tmp for the backup of the rules"
        return 1
    fi
    logger "Backing up /var/ossec/etc/rules and /var/ossec/etc/decoders into $BACKUP_DIR/"
    for dir in rules decoders; do
        if ! { mkdir "$BACKUP_DIR/$dir" && \cp -a "/var/ossec/etc/$dir/." "$BACKUP_DIR/$dir/"; }; then
            logger -e "Could not back up /var/ossec/etc/$dir: nothing was changed"
            return 1
        fi
    done
}

# Restore backup rules in case of failure: the files this run added are removed and every backed-up file is copied
# back with its owner and mode (--remove-destination: a link in its place is replaced, never written through), then
# ossec.conf as it was before install_lists named the CDB lists (a list it added stays: unnamed, it is unused)
restore_backup() {
    local file dir failed=0

    if [[ -z "${BACKUP_DIR:-}" || ! -d "$BACKUP_DIR/rules" || ! -d "$BACKUP_DIR/decoders" ]]; then
        logger -e "No backup of the rules and decoders to restore"
        return 1
    fi
    logger -e "Attempting to restore backed up rules and decoders from $BACKUP_DIR..."
    for file in "${ADDED_FILES[@]}"; do
        rm -f -- "$file" || failed=1
    done
    for dir in rules decoders; do
        \cp -a --remove-destination "$BACKUP_DIR/$dir/." "/var/ossec/etc/$dir/" || failed=1
    done
    if [[ -n "${OSSEC_CONF_BACKUP:-}" && -f "$OSSEC_CONF_BACKUP" ]]; then
        logger -e "Restoring /var/ossec/etc/ossec.conf from $OSSEC_CONF_BACKUP..."
        \cp -p "$OSSEC_CONF_BACKUP" /var/ossec/etc/ossec.conf || failed=1
    fi

    if [[ $failed -ne 0 ]]; then
        logger -e "The restore is incomplete: copy $BACKUP_DIR/rules and $BACKUP_DIR/decoders back into /var/ossec/etc by hand"
        return 1
    fi
}

# Undo this run and exit 1. With "restart", the manager has been restarted with the new files, so it is restarted
# again with the old ones.
rollback() {
    restore_backup
    if [[ "${1:-}" == "restart" ]] && ! restart_manager; then
        logger -e "The manager didn't restart with the restored rules either"
    fi
    logger -e "The SOCFortress ruleset was not installed"
    exit 1
}

# Remove the clone of the repository
remove_clone() {
    if [[ -n "${REPO_DIR:-}" && -d "$REPO_DIR" ]]; then
        rm -rf "$REPO_DIR"
    fi
}

# Install the repository's rule and decoder files, from the clone at $1. Every file ending in "xml" goes to
# /var/ossec/etc/rules, but a decoder file goes to /var/ossec/etc/decoders (tests/check_packs.py checks this list
# against the packs' decoder files). install replaces a file of the same name, never writes through a link in its
# place, and sets the owner and mode. ADDED_FILES lists the files that weren't there before, for restore_backup.
install_files() {
    local repo="$1"
    local decoders=(
        "decoder-linux-sysmon.xml"
        "yara_decoders.xml"
        "auditd_decoders.xml"
        "naxsi-opnsense_decoders.xml"
        "maltrail_decoders.xml"
        "decoder-manager-logs.xml"
        "mikrotik_decoders.xml"
        "waf_decoders.xml"
    )
    local file name dest decoder i
    local -A seen=()
    local sources=() dests=()

    # Every destination first, so two files of the same name stop the install before it changes anything
    while IFS= read -r -d '' file; do
        name="${file##*/}"
        if [[ -n "${seen[$name]:-}" ]]; then
            logger -e "Two files are named $name: ${seen[$name]#"$repo"/} and ${file#"$repo"/}"
            return 1
        fi
        seen[$name]="$file"
        dest="/var/ossec/etc/rules/$name"
        for decoder in "${decoders[@]}"; do
            if [[ "$name" == "$decoder" ]]; then
                dest="/var/ossec/etc/decoders/$name"
            fi
        done
        sources+=("$file")
        dests+=("$dest")
    done < <(find "$repo" -path "$repo/.git" -prune -o -type f -name '*xml' -print0)
    if [[ ${#sources[@]} -eq 0 ]]; then
        logger -e "No rule files found in the SOCFortress rules repository"
        return 1
    fi

    for i in "${!sources[@]}"; do
        if [[ ! -e "${dests[$i]}" && ! -L "${dests[$i]}" ]]; then
            ADDED_FILES+=("${dests[$i]}")
        fi
        if ! install -o wazuh -g wazuh -m 660 -T "${sources[$i]}" "${dests[$i]}"; then
            logger -e "Could not install ${dests[$i]}"
            return 1
        fi
    done
    logger "Installed ${#sources[@]} rule and decoder files"
}

# Install the CDB lists that rules look up (<list> in a rule file), from the repository cloned at $1: each list is
# copied to /var/ossec/etc/lists, unless the manager has one of that name already, and named in the <ruleset> of
# ossec.conf, where Wazuh loads lists from. A rule whose list isn't named there is ignored (warning 7616). A list is
# where a manager says what is normal (common-ports), so one already there is kept, with a warning when it differs.
# The wazuh group can write to etc/lists, so nothing is written through a link there: install creates a new file and
# sets its owner and mode on it. ossec.conf is backed up first to a new file (mktemp: ossec.conf can hold keys), which
# restore_backup puts back. tests/check_packs.py checks that "lists" names every list a rule reads, and
# tests/run_tests.sh installs the lists with this function.
install_lists() {
    local repo="$1"
    local lists=(
        "Auditd/bash_profile"
        "Windows Powershell/malicious-powershell"
        "Windows_Sysmon/common-ports"
    )
    local python="/var/ossec/framework/python/bin/python3"
    local list name dest added backup failed=0 paths=()

    backup="$(mktemp /tmp/wazuh_ossec.conf.XXXXXX)" || return 1
    if ! \cp -p /var/ossec/etc/ossec.conf "$backup"; then
        rm -f "$backup"
        return 1
    fi
    OSSEC_CONF_BACKUP="$backup"
    logger "Backed up /var/ossec/etc/ossec.conf to $backup"
    for list in "${lists[@]}"; do
        name="${list##*/}"
        dest="/var/ossec/etc/lists/$name"
        if [[ -L "$dest" ]]; then
            logger -w "Kept $dest, a symbolic link: compare what it points to with SOCFortress's $list"
        elif [[ ! -e "$dest" ]]; then
            logger "Installing CDB list $name into /var/ossec/etc/lists"
            if ! install -o wazuh -g wazuh -m 660 -T "$repo/$list" "$dest"; then
                failed=1
                continue
            fi
        elif [[ ! -f "$dest" ]]; then
            logger -e "$dest is not a file: not named in ossec.conf"
            failed=1
            continue
        elif [[ "$(sha256sum < "$dest")" != "$(sha256sum < "$repo/$list")" ]]; then
            logger -w "Kept $dest, which differs from SOCFortress's $list: compare the two"
        fi
        paths+=("etc/lists/$name")
    done
    if [[ ${#paths[@]} -eq 0 ]]; then
        return 1
    fi

    if [[ ! -x "$python" ]]; then
        logger -e "$python could not be found: add $(printf '<list>%s</list> ' "${paths[@]}")to the <ruleset> of /var/ossec/etc/ossec.conf by hand"
        return 1
    fi
    added="$("$python" -I "$repo/tools/declare_cdb_lists.py" /var/ossec/etc/ossec.conf "${paths[@]}")" || return 1
    if [[ -n "$added" ]]; then
        logger "Named in the <ruleset> of /var/ossec/etc/ossec.conf: ${added//$'\n'/ }"
    else
        logger "The <ruleset> of /var/ossec/etc/ossec.conf already names every CDB list"
    fi
    return "$failed"
}

# Clone the SOCFortress rules into a new directory only root can open, since install_lists runs a script from it:
# a fixed path in /tmp could be a directory another user made, and changes, first. It is removed when the script exits.
clone_rules() {
    if ! REPO_DIR="$(mktemp -d /tmp/Wazuh-Rules.XXXXXX)"; then
        logger -e "Could not create a directory in /tmp for the SOCFortress rules"
        return 1
    fi
    trap remove_clone EXIT
    if ! git clone https://github.com/socfortress/Wazuh-Rules.git "$REPO_DIR"; then
        logger -e "Failed to clone SOCFortress rules repository: nothing was changed"
        return 1
    fi
}

# Check the rules and decoders before the restart: wazuh-analysisd -t loads them as the restart would, and exits
# non-zero on an error. A warning, such as 7612 for a rule ID defined twice, doesn't stop it, but it is shown: the
# rule it names doesn't work.
check_ruleset() {
    local output

    logger "Checking the rules and decoders with wazuh-analysisd -t"
    if ! output="$(/var/ossec/bin/wazuh-analysisd -t 2>&1)"; then
        printf '%s\n' "$output"
        logger -e "wazuh-analysisd -t refused the rules and decoders, so the manager was not restarted"
        return 1
    fi
    if [[ -n "$output" ]]; then
        printf '%s\n' "$output"
        logger -w "wazuh-analysisd -t printed the messages above: the manager starts, but a rule they name is ignored"
    fi
}

# Main function
main() {
    parse_args "$@"
    if [[ "$DEBUG" == true ]]; then
        set -x
    fi

    # (the manager's container image has no clear)
    if command -v clear &>/dev/null; then
        clear
    fi

    # Check if running as root
    if [[ "$EUID" -ne 0 ]]; then
        logger -e "This script must be run as root."
        exit 1
    fi

    # Determine package manager
    SYS_TYPE=$(detect_package_manager) || exit 1

    # Confirmation prompt unless skipped
    if [[ "$SKIP_CONFIRMATION" != "true" ]]; then
        while true; do
            if ! read -r -p "Do you wish to configure Wazuh with the SOCFortress ruleset? WARNING - Files in /var/ossec/etc/rules with the same name as a SOCFortress file will be replaced, the SOCFortress CDB lists are added to /var/ossec/etc/lists (a list already there is kept) and to the <ruleset> of ossec.conf, and where one of your rules has the same ID as a SOCFortress rule, Wazuh 4.5 and later silently drop one of the two (older versions fail to start). Back up your rules first... continue? (y/n) " yn; then
                echo
                logger -e "No answer could be read. Run with -y to skip the prompt."
                exit 1
            fi
            case $yn in
                [Yy]* ) break;;
                [Nn]* ) exit;;
                * ) echo "Please answer yes or no.";;
            esac
        done
    else
        logger "Confirmation skipped with -y flag"
    fi

    # Run installation. Until install_files, nothing on the manager has changed, so a failure only stops.
    check_dependencies
    logger "Beginning the installation process"
    check_manager || exit 1
    backup_files || exit 1
    clone_rules || exit 1
    mapfile -t RUNNING_BEFORE < <(running_daemons)
    logger "Running before the install: ${RUNNING_BEFORE[*]:-none}"

    install_files "$REPO_DIR" || rollback
    if ! install_lists "$REPO_DIR"; then
        logger -w "The CDB lists are not all installed: until they are, Wazuh ignores the rules that read them"
    fi

    # Show the manager's version
    /var/ossec/bin/wazuh-control info 2>&1

    check_ruleset || rollback
    logger "Rules installed, attempting to restart the Wazuh-Manager service"
    restart_manager || rollback restart
    health_check || rollback restart

    logger "The rules and decoders from before are in $BACKUP_DIR"
    logger "Installation process completed"
}

# Run the main function, unless this file is sourced (tests/run_tests.sh sources it to test install_lists).
# Read from a pipe (curl ... | bash), BASH_SOURCE is empty and main runs.
if [[ "${BASH_SOURCE[0]:-$0}" == "$0" ]]; then
    main "$@"
fi

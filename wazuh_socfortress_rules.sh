#!/bin/bash
PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin

# Default configuration
SKIP_CONFIRMATION=false
DEBUG=false

# Function to print usage information
usage() {
    echo "Usage: $0 [OPTIONS]"
    echo "Configure Wazuh with SOCFortress ruleset"
    echo ""
    echo "Options:"
    echo "  -y, --yes         Skip confirmation prompt"
    echo "  -d, --debug       Enable debug output"
    echo "  -h, --help        Display this help message"
    exit 1
}

# Parse command line arguments
while [[ $# -gt 0 ]]; do
    case $1 in
        -y|--yes)
            SKIP_CONFIRMATION=true
            shift
            ;;
        -d|--debug)
            DEBUG=true
            shift
            ;;
        -h|--help)
            usage
            ;;
        *)
            echo "Unknown option: $1"
            usage
            ;;
    esac
done

# Set debug output if enabled
[[ "$DEBUG" == true ]] && debug="--debug" || debug=""

# Logger function for consistent output formatting
logger() {
    local now=$(date +'%m/%d/%Y %H:%M:%S')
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

# Determine package manager
detect_package_manager() {
    if command -v yum &>/dev/null; then
        echo "yum"
    elif command -v zypper &>/dev/null; then
        echo "zypper"
    elif command -v apt-get &>/dev/null; then
        echo "apt-get"
    else
        logger -e "Unable to determine package manager. Exiting."
        exit 1
    fi
}

# Check for required dependencies
check_dependencies() {
    if ! command -v git &>/dev/null; then
        logger -e "git package could not be found. Please install with $(SYS_TYPE) install git."
        exit 1
    fi
    logger "Git package found. Continuing..."
}

# Check system architecture
check_architecture() {
    if [[ "$(uname -m)" != "x86_64" ]]; then
        logger -e "Incompatible system. This script must be run on a 64-bit system."
        exit 1
    fi
}

# Restart service with appropriate method
restart_service() {
    local service_name="$1"
    
    if systemctl --version &>/dev/null; then
        logger "Restarting $service_name using systemd..."
        systemctl restart "$service_name.service" ${debug}
    elif service --version &>/dev/null; then
        logger "Restarting $service_name using service..."
        service "$service_name" restart ${debug}
    elif [[ -x "/etc/rc.d/init.d/$service_name" ]]; then
        logger "Restarting $service_name using init script..."
        "/etc/rc.d/init.d/$service_name" start ${debug}
    else
        logger -e "${service_name^} could not restart. No service manager found on the system."
        return 1
    fi
    
    # Check restart status
    if [[ $? -ne 0 ]]; then
        logger -e "${service_name^} could not be restarted. Please check /var/ossec/logs/ossec.log for details."
        return 1
    else
        logger "${service_name^} restarted successfully"
        return 0
    fi
}

# Restore backup rules in case of failure
restore_backup() {
    logger -e "Attempting to restore backed up rules..."
    if [[ -n "${RULES_BACKUP:-}" && -d "$RULES_BACKUP" ]]; then
        \cp -r "$RULES_BACKUP"/* /var/ossec/etc/rules/
        chown wazuh:wazuh /var/ossec/etc/rules/*
        chmod 660 /var/ossec/etc/rules/*
    fi
    # ossec.conf as it was before install_lists named the CDB lists (a list it added stays: unnamed, it is unused)
    if [[ -n "${OSSEC_CONF_BACKUP:-}" && -f "$OSSEC_CONF_BACKUP" ]]; then
        logger -e "Restoring /var/ossec/etc/ossec.conf from $OSSEC_CONF_BACKUP..."
        \cp -p "$OSSEC_CONF_BACKUP" /var/ossec/etc/ossec.conf
    fi
    restart_service "wazuh-manager"
    remove_clone
}

# Remove the clone of the repository
remove_clone() {
    if [[ -n "${REPO_DIR:-}" && -d "$REPO_DIR" ]]; then
        rm -rf "$REPO_DIR"
    fi
}

# Perform health check on Wazuh manager
health_check() {
    logger "Performing a health check"
    cd /var/ossec || exit 1
    restart_service "wazuh-manager"
    
    # Wait for service to fully start
    sleep 20
    
    if [[ -n "$(/var/ossec/bin/wazuh-control status | grep 'wazuh-logcollector not running...')" ]]; then
        logger -e "Wazuh-Manager Service is not healthy. Please check /var/ossec/logs/ossec.log for details."
        return 1
    else
        logger "Wazuh-Manager Service is healthy. Thanks for checking us out :)"
        logger "Get started with our free-for-life tier here: https://www.socfortress.co/trial.html Happy Defending!"
        remove_clone
        return 0
    fi
}

# Move decoder files to appropriate location
move_decoders() {
    local decoders=(
        "decoder-linux-sysmon.xml"
        "yara_decoders.xml"
        "auditd_decoders.xml"
        "naxsi-opnsense_decoders.xml"
        "maltrail_decoders.xml"
        "decoder-manager-logs.xml"
    )
    
    for decoder in "${decoders[@]}"; do
        if [[ -f "/var/ossec/etc/rules/$decoder" ]]; then
            logger "Moving decoder $decoder to decoders directory"
            mv "/var/ossec/etc/rules/$decoder" "/var/ossec/etc/decoders/"
        fi
    done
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

# Clone and install SOCFortress rules
clone_rules() {
    logger "Beginning the installation process"
    
    # Check if Wazuh manager is installed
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
    
    # Backup existing rules, into a new directory only root can open
    if ! RULES_BACKUP="$(mktemp -d /tmp/wazuh_rules_backup.XXXXXX)"; then
        logger -e "Could not create a directory in /tmp for the backup of the rules"
        return 1
    fi
    logger "Backing up current rules into $RULES_BACKUP/"
    \cp -r /var/ossec/etc/rules/* "$RULES_BACKUP"/
    
    # Clone and install new rules. The clone goes into a new directory only root can open, since install_lists runs
    # a script from it: a fixed path in /tmp could be a directory another user made, and changes, first.
    if ! REPO_DIR="$(mktemp -d /tmp/Wazuh-Rules.XXXXXX)"; then
        logger -e "Could not create a directory in /tmp for the SOCFortress rules"
        return 1
    fi
    if ! git clone https://github.com/socfortress/Wazuh-Rules.git "$REPO_DIR"; then
        logger -e "Failed to clone SOCFortress rules repository"
        remove_clone
        return 1
    fi
    
    cd "$REPO_DIR" || return 1
    find . -name '*xml' -exec mv {} /var/ossec/etc/rules/ \;
    
    # Move decoders to appropriate directory
    move_decoders
    
    # Install the CDB lists the rules read
    if ! install_lists "$REPO_DIR"; then
        logger -w "The CDB lists are not all installed: until they are, Wazuh ignores the rules that read them"
    fi
    
    # Show the manager's version
    /var/ossec/bin/wazuh-control info 2>&1
    
    # Set permissions
    chown wazuh:wazuh /var/ossec/etc/rules/*
    chmod 660 /var/ossec/etc/rules/*
    
    # Restart service
    logger "Rules downloaded, attempting to restart the Wazuh-Manager service"
    if ! restart_service "wazuh-manager"; then
        restore_backup
        return 1
    fi
    
    return 0
}

# Main function
main() {
    clear
    
    # Check if running as root
    if [[ "$EUID" -ne 0 ]]; then
        logger -e "This script must be run as root."
        exit 1
    fi
    
    # Determine package manager
    SYS_TYPE=$(detect_package_manager)
    
    # Confirmation prompt unless skipped
    if [[ "$SKIP_CONFIRMATION" != "true" ]]; then
        while true; do
            read -p "Do you wish to configure Wazuh with the SOCFortress ruleset? WARNING - Files in /var/ossec/etc/rules with the same name as a SOCFortress file will be replaced, the SOCFortress CDB lists are added to /var/ossec/etc/lists (a list already there is kept) and to the <ruleset> of ossec.conf, and where one of your rules has the same ID as a SOCFortress rule, Wazuh 4.5 and later silently drop one of the two (older versions fail to start). Back up your rules first... continue? (y/n) " yn
            case $yn in
                [Yy]* ) break;;
                [Nn]* ) exit;;
                * ) echo "Please answer yes or no.";;
            esac
        done
    else
        logger "Confirmation skipped with -y flag"
    fi
    
    # Run installation
    check_dependencies
    check_architecture
    clone_rules
    health_check
    
    logger "Installation process completed"
}

# Run the main function, unless this file is sourced (tests/run_tests.sh sources it to test install_lists).
# Read from a pipe (curl ... | bash), BASH_SOURCE is empty and main runs.
if [[ "${BASH_SOURCE[0]:-$0}" == "$0" ]]; then
    main "$@"
fi

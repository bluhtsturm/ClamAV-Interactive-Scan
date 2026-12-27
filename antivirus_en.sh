#!/usr/bin/env bash
#
# antivirus_en.sh — interactive ClamAV scanner with a live progress bar
#
# Scans the running system, an external drive or any directory. Either with
# clamscan (standalone process, loads the signature database itself) or via
# clamd/clamdscan (daemon, much faster, can be parallelised). The progress
# bar is fed live from ClamAV's own output.
#
# License: MIT
#

# No "set -e": clamscan returns exit code 1 on a detection and 2 on errors —
# neither of these is a script failure.
set -uo pipefail

VERSION="1.3.2"

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

# Size of the chunks used by the parallel clamdscan path (files per chunk).
# Smaller = finer-grained progress and faster stall detection, but more
# process starts. 1000–5000 is a sensible range.
CHUNK_SIZE=2000

# STALL_TIMEOUT is the real safety net: seconds WITHOUT a single new result
# line after which a chunk is considered stuck. What is measured is progress,
# not total runtime — a slow machine (weak CPU, few threads, huge media
# files) may take as long as it likes as long as it keeps moving at all.
# Only genuine standstill is aborted.
STALL_TIMEOUT=900

# Absolute upper bound per chunk as a last resort in case stall detection
# fails. Deliberately very high — it should never trigger in normal use.
BATCH_TIMEOUT=28800

# Extra paths that should always be skipped. Useful for Wine/Proton/Steam
# trees with hundreds of thousands of tiny files, or for network mounts.
# Example:
#   EXCLUDE_PATHS=( /opt/wine-staging "$HOME/.wine" "$HOME/.steam" )
# Entries are taken literally: "[", "*" or "?" in a folder name are ordinary
# characters. Symlinks in them are resolved.
# A scan that STARTS inside an excluded path still scans it — an explicit
# choice wins (this also applies to SNAPSHOT_PATHS and the quarantine).
EXCLUDE_PATHS=()

# Snapshot trees such as snapper's /.snapshots (openSUSE). Scanning them
# would scan the whole system once more per snapshot.
SNAPSHOT_PATHS=( /.snapshots )

# Pseudo filesystems that must never be scanned — not even if the scan is
# meant to start inside one of them.
PSEUDO_PATHS=( /proc /sys /dev /run /snap )

# The exception to that: Fedora, Arch and openSUSE mount USB drives below /run.
REMOVABLE_PATHS=( /run/media )

# Service names differ between distributions:
#   clamav-daemon / clamav-freshclam   Debian, Ubuntu, Arch (upstream names)
#   clamd@scan    / clamav-freshclam   Fedora, RHEL
#   clamd         / freshclam          openSUSE
CLAMD_UNITS=( clamav-daemon clamd@scan clamd )
FRESHCLAM_UNITS=( clamav-freshclam freshclam )

# The configuration of clamd has a different place on each distribution, too.
# The first readable file counts.
CLAMD_CONFS=( /etc/clamav/clamd.conf /etc/clamd.d/scan.conf /etc/clamd.conf )

# Largest file in MB that clamscan is supposed to check. More than 2000 is of no
# use: ClamAV gives up shortly before 2 GiB, and does so without an error.
MAX_FILE_MB=2000

# ---------------------------------------------------------------------------
# Prerequisites
# ---------------------------------------------------------------------------

# Required: associative arrays (4.0), "wait -n" (4.3) and "mapfile -d" (4.4).
if [ -z "${BASH_VERSINFO:-}" ] ||
   [ "${BASH_VERSINFO[0]}" -lt 4 ] ||
   { [ "${BASH_VERSINFO[0]}" -eq 4 ] && [ "${BASH_VERSINFO[1]}" -lt 4 ]; }; then
    echo "This script requires Bash 4.4 or newer." >&2
    exit 1
fi

# The real user behind sudo/doas — logs and quarantine belong in their home.
APP_USER=${SUDO_USER:-${DOAS_USER:-${USER:-$(id -un)}}}
HOME_DIR=$(getent passwd "$APP_USER" | cut -d: -f6)
[ -n "$HOME_DIR" ] && [ -d "$HOME_DIR" ] || HOME_DIR="/tmp"
QUARANTINE_PATH="$HOME_DIR/clamav_quarantine"

# Colours only when stdout really is a terminal.
# $'...' (ANSI-C quoting) puts the actual escape bytes into the variable —
# that way both echo and printf work without -e.
if [ -t 1 ]; then
    GREEN=$'\033[0;32m'; GRAY=$'\033[0;37m'; YELLOW=$'\033[1;33m'
    RED=$'\033[0;31m';   BOLD=$'\033[1m';    RESET=$'\033[0m'
    CLREOL=$'\033[K';    HIDE=$'\033[?25l';  SHOW=$'\033[?25h'
else
    GREEN=""; GRAY=""; YELLOW=""; RED=""; BOLD=""; RESET=""
    CLREOL=""; HIDE=""; SHOW=""
fi

FRESHCLAM_UNIT=""        # the freshclam service we stopped (to restart it)
QUARANTINE_DIR=""        # set only while the current scan uses the quarantine
RESULTS_FILE=""
WORK_DIR=""              # temp directory of the current scan, holds the next five
FILE_LIST=""
BIG_LIST=""              # files above SIZE_LIMIT that clamscan can still check
HUGE_LIST=""             # files above MAX_FILE_MB that cannot be checked at all
CHUNK_DIR=""
RC_FILE=""
RUN_PID=""
CLEANED=false
CROSS_DEVICE=false
THREADS=1
SKIPPED_FILES=0          # not readable, therefore not in the file list
SKIPPED_DIRS=0
SKIPPED_NAMES=0          # line break in the name: impossible in a file list
LIST_ERRORS=()           # anything else that went wrong while collecting
CLAMD_CONF=""            # the configuration file that read_clamd_conf has found
SIZE_LIMIT=0             # largest file in bytes that the chosen scanner checks
LIMIT_KNOWN=no           # no: SIZE_LIMIT is merely a cautious assumption
ALERT_EXCEEDS=no         # AlertExceedsMax: clamd reports oversized files as found
GONE_PATHS=()            # deleted or moved while the scan was running
LOST_FILES=0             # of these: because their filesystem was unmounted
TERM_COLS=80
COLS_CHECKED=-1
LAST_DRAW=-1
FIRST_RESULT_AT=-1       # SECONDS at the first result (basis of the estimate)
ACTIVE_EXCLUDES=()       # what build_file_list actually leaves out
SAME_FS_ROOTS=()         # Btrfs subvolumes scanned as extra start points
MEDIA_ROOTS=()           # the same for removable media below a pseudo path

check_command() { command -v "$1" >/dev/null 2>&1; }

# is_below PATH DIR  -> 0 if PATH is DIR itself or lies below it
is_below() {
    case "$1/" in
        "${2%/}"/*) return 0 ;;
    esac
    return 1
}

# physical_path PATH  -> PATH without symlinks and ".." on stdout. The path
# does not have to exist.
physical_path() { realpath -m -- "$1" 2>/dev/null || printf '%s\n' "$1"; }

# new_file VAR NAME SUFFIX  -> creates an empty file, VAR = its path
# Goes to the user's home, or to the temp directory if that is not writable.
# A name that is already taken gets "_2", "_3" ... appended. noclobber (set -C)
# creates the file exclusively, so two sessions in the same second can never
# end up with the same one.
new_file() {
    local dir n candidate
    for dir in "$HOME_DIR" "${TMPDIR:-/tmp}"; do
        for (( n = 1; n < 1000; n++ )); do
            candidate="$dir/$2"
            [ "$n" -gt 1 ] && candidate+="_$n"
            candidate+=$3
            if [ ! -e "$candidate" ] && [ ! -L "$candidate" ]; then
                if ( set -C; : > "$candidate" ) 2>/dev/null; then
                    printf -v "$1" '%s' "$candidate"
                    return 0
                fi
                # Still not there? Then nobody was faster — the directory
                # simply is not writable.
                [ -e "$candidate" ] || [ -L "$candidate" ] || break
            fi
        done
    done
    return 1
}

# Runs a command with root privileges — directly if we already are root,
# otherwise through sudo or doas (common on Alpine, Void or minimal setups). This keeps
# the script usable on systems without sudo installed.
as_root() {
    if [ "$EUID" -eq 0 ]; then
        "$@"
    elif check_command sudo; then
        sudo "$@"
    elif check_command doas; then
        doas "$@"
    else
        echo "${YELLOW}Root privileges required, but neither sudo nor doas is available:${RESET} $*" >&2
        return 1
    fi
}

# ---------------------------------------------------------------------------
# Cleanup
# ---------------------------------------------------------------------------

# Terminates the whole worker hierarchy in the right order:
#   1. the dispatcher and its worker subshells, so no further chunk starts,
#   2. the actual scanners (timeout -> script -> clamdscan) via the recorded
#      PID files; without this step the scanner outlives the signal sent to
#      its parent,
#   3. a short grace period so the processes are gone before their working
#      directory is removed.
kill_workers() {
    local pidfile pid i

    if [ -n "$RUN_PID" ] && kill -0 "$RUN_PID" 2>/dev/null; then
        check_command pkill && pkill -TERM -P "$RUN_PID" 2>/dev/null
        kill -TERM "$RUN_PID" 2>/dev/null
    fi

    if [ -n "$CHUNK_DIR" ] && [ -d "$CHUNK_DIR" ]; then
        for pidfile in "$CHUNK_DIR"/part_*.pid; do
            [ -f "$pidfile" ] || continue
            pid=$(cat "$pidfile" 2>/dev/null) || continue
            [ -n "$pid" ] || continue
            check_command pkill && pkill -TERM -P "$pid" 2>/dev/null
            kill -TERM "$pid" 2>/dev/null
        done
    fi

    if [ -n "$RUN_PID" ]; then
        for (( i = 0; i < 20; i++ )); do
            kill -0 "$RUN_PID" 2>/dev/null || break
            sleep 0.1
        done
        kill -KILL "$RUN_PID" 2>/dev/null
    fi
    return 0
}

# Removes the temporary files of a scan and hands its log over to the real
# user. Runs after EVERY scan, not only on exit — otherwise a session with
# several scans piles up temp files and leaves root-owned logs behind.
finish_scan() {
    [ -n "$WORK_DIR" ] && rm -rf -- "$WORK_DIR"
    WORK_DIR=""; FILE_LIST=""; BIG_LIST=""; HUGE_LIST=""; CHUNK_DIR=""; RC_FILE=""

    # hand the log file over to the real user, not to root
    if [ "$EUID" -eq 0 ] && [ -n "$RESULTS_FILE" ] && [ -f "$RESULTS_FILE" ]; then
        chown "$APP_USER:" "$RESULTS_FILE" 2>/dev/null
    fi
    return 0
}

cleanup() {
    # The EXIT trap also fires after a signal trap — without this guard the
    # cleanup would run twice.
    [ "$CLEANED" = true ] && return 0
    CLEANED=true

    printf '%s' "$SHOW"          # make the cursor visible again
    kill_workers

    # Still set: aborted during the update, or the first restart failed
    if [ -n "$FRESHCLAM_UNIT" ]; then
        local unit=$FRESHCLAM_UNIT
        if restart_freshclam; then
            echo "$unit is running again."
        else
            echo "${RED}$unit stays off — signatures are no longer updated automatically.${RESET}"
            echo "Start it by hand (as root): systemctl start $unit"
        fi
    fi

    finish_scan
    return 0
}

trap 'cleanup' EXIT
trap 'printf "\n%sAborted by user.%s\n" "$YELLOW" "$RESET"; exit 130' INT
trap 'exit 143' TERM

# ---------------------------------------------------------------------------
# Input helpers (handle EOF properly instead of spinning forever)
# ---------------------------------------------------------------------------

# ask_yes_no "question" [y|n]  -> return code 0 = yes, 1 = no/EOF
ask_yes_no() {
    local prompt=$1 default=${2:-n} reply
    if [ "$default" = "y" ]; then
        printf '%s [Y/n]: ' "$prompt"
    else
        printf '%s [y/N]: ' "$prompt"
    fi
    read -r reply || { echo; return 1; }
    reply=${reply:-$default}
    [[ "$reply" =~ ^([Yy]|[Yy][Ee][Ss])$ ]]
}

# ask_line "question"  -> answer on stdout (empty on EOF)
ask_line() {
    local prompt=$1 reply
    printf '%s' "$prompt" >&2
    read -r reply || reply=""
    printf '%s' "$reply"
}

# fmt_duration VAR seconds  -> VAR = HH:MM:SS or MM:SS
# Writes into a variable instead of stdout, so callers need no $(...)
# subshell — the progress bar calls this every second.
fmt_duration() {
    local s=$2
    if [ "$s" -ge 3600 ]; then
        printf -v "$1" '%d:%02d:%02d' $(( s / 3600 )) $(( (s % 3600) / 60 )) $(( s % 60 ))
    else
        printf -v "$1" '%02d:%02d' $(( s / 60 )) $(( s % 60 ))
    fi
}

# fmt_size VAR bytes  -> VAR = "25 MB"
fmt_size() {
    if [ "$2" -ge 1048576 ]; then
        printf -v "$1" '%d MB' $(( $2 / 1048576 ))
    else
        printf -v "$1" '%d KB' $(( $2 / 1024 ))
    fi
}

# ---------------------------------------------------------------------------
# Distribution detection (also evaluates ID_LIKE)
# ---------------------------------------------------------------------------

detect_family() {
    local id="" like=""
    if [ -f /etc/os-release ]; then
        # shellcheck disable=SC1091
        . /etc/os-release
        id="${ID:-}"; like="${ID_LIKE:-}"
    fi
    case " $id $like " in
        *" debian "*|*" ubuntu "*)            echo "debian" ;;
        *" fedora "*|*" rhel "*|*" centos "*) echo "fedora" ;;
        *" arch "*)                           echo "arch"   ;;
        *" suse "*|*" opensuse "*)            echo "suse"   ;;
        *)                                    echo "unknown" ;;
    esac
}

install_clamav() {
    case "$(detect_family)" in
        debian) as_root apt update && as_root apt install -y clamav clamav-daemon ;;
        fedora) as_root dnf install -y clamav clamav-update clamd ;;
        arch)   as_root pacman -S --needed --noconfirm clamav ;;
        suse)   as_root zypper install -y clamav ;;
        *)
            echo "Unknown distribution. Please install ClamAV manually."
            exit 1
            ;;
    esac
}

if ! check_command clamscan && ! check_command clamdscan; then
    echo "ClamAV was not found."
    if ask_yes_no "Install it now?" y; then
        install_clamav
        if ! check_command clamscan && ! check_command clamdscan; then
            echo "${RED}ClamAV is still not available — did the installation fail?${RESET}"
            exit 1
        fi
    else
        echo "Cannot continue without ClamAV. Aborting."
        exit 1
    fi
fi

# ---------------------------------------------------------------------------
# Update signatures
# ---------------------------------------------------------------------------

# Starts the freshclam service again if we stopped it. The unit is only
# forgotten once the start has worked — otherwise cleanup() tries once more
# on exit, and a service that stays off cannot go unnoticed.
restart_freshclam() {
    local err
    [ -n "$FRESHCLAM_UNIT" ] || return 0
    if err=$(as_root systemctl start "$FRESHCLAM_UNIT" 2>&1); then
        FRESHCLAM_UNIT=""
        return 0
    fi
    echo "${YELLOW}Warning:${RESET} $FRESHCLAM_UNIT could not be started again${err:+: $err}"
    return 1
}

update_signatures() {
    local unit
    echo
    ask_yes_no "Update virus signatures?" y || return 0

    # freshclam cannot run while the service holds a lock on the log file.
    for unit in "${FRESHCLAM_UNITS[@]}"; do
        systemctl is-active --quiet "$unit" 2>/dev/null || continue
        echo "Stopping $unit for the duration of the update ..."
        # Remember the unit first: Ctrl+C may hit while it is being stopped.
        FRESHCLAM_UNIT=$unit
        if ! as_root systemctl stop "$unit" &&
           systemctl is-active --quiet "$unit" 2>/dev/null; then
            FRESHCLAM_UNIT=""          # was never stopped
        fi
        break
    done

    echo "Updating signatures ..."
    if ! as_root freshclam; then
        echo "${YELLOW}Warning:${RESET} update failed — scanning with the existing signatures."
    fi

    restart_freshclam || echo "Trying again when the script exits."
}

# ---------------------------------------------------------------------------
# Start clamd on demand
# ---------------------------------------------------------------------------

start_clamd_if_needed() {
    local unit="" u i

    # Already answering? Then it does not matter how it was started
    # (systemd, by hand, in a container ...).
    clamdscan --ping 1 >/dev/null 2>&1 && return 0

    for u in "${CLAMD_UNITS[@]}"; do
        if systemctl is-active --quiet "$u" 2>/dev/null; then
            unit=$u
            break
        fi
    done
    if [ -z "$unit" ]; then
        # start the first unit this system actually has
        for u in "${CLAMD_UNITS[@]}"; do
            systemctl cat "$u" >/dev/null 2>&1 || continue
            echo "Starting clamd ($u) ..."
            as_root systemctl start "$u" && unit=$u
            break
        done
    fi
    if [ -z "$unit" ]; then
        echo "${YELLOW}No clamd service found, or it could not be started.${RESET}"
        return 1
    fi

    # "active" does not mean ready: after a (re)start clamd needs up to
    # ~60 s to load the signature database and only answers after that.
    echo "Waiting for clamd (loading the database may take up to a minute) ..."
    for (( i = 0; i < 60; i++ )); do
        clamdscan --ping 1 >/dev/null 2>&1 && return 0
        sleep 1
    done
    echo "${YELLOW}clamd is not responding.${RESET}"
    return 1
}

# ---------------------------------------------------------------------------
# Limits of clamd
# ---------------------------------------------------------------------------

# clamd does not check a file that is larger than MaxFileSize or MaxScanSize —
# and reports it as "OK" all the same. clamdscan cannot change these limits, so
# the script has to know them. Sets CLAMD_CONF, SIZE_LIMIT, LIMIT_KNOWN,
# ALERT_EXCEEDS and max_threads (of perform_scan). If nothing can be found out,
# the smallest default that ClamAV has ever had applies: checking too many files
# again only costs time, taking an unchecked one for checked would be wrong.
read_clamd_conf() {
    local conf values="" pid age now changed small=$(( 25 * 1048576 ))
    CLAMD_CONF=""; SIZE_LIMIT=$small; LIMIT_KNOWN=no; ALERT_EXCEEDS=no; max_threads=0

    for conf in "${CLAMD_CONFS[@]}"; do
        [ -r "$conf" ] && [ -f "$conf" ] && { CLAMD_CONF=$conf; break; }
    done
    [ -n "$CLAMD_CONF" ] || return 0

    # clamconf adds what is not in the file: the defaults of the installed
    # version. It only accepts a directory with a "clamd.conf" in it, but Fedora
    # uses another name — hence the copy.
    if check_command clamconf && mkdir -p "$WORK_DIR/conf" &&
       cp -- "$CLAMD_CONF" "$WORK_DIR/conf/clamd.conf" 2>/dev/null; then
        values=$(clamconf -c "$WORK_DIR/conf" 2>/dev/null)
    fi
    values+=$'\n'$(cat -- "$CLAMD_CONF")

    # clamconf writes 'MaxFileSize = "26214400"', the file says
    # "MaxFileSize 25M". 0 or "disabled" means unlimited.
    read -r SIZE_LIMIT ALERT_EXCEEDS max_threads < <(
        awk -v max="$(( MAX_FILE_MB * 1048576 ))" '
            function bytes(v,   n, unit) {
                n = v + 0
                unit = tolower(substr(v, length(v)))
                if (unit == "k") n *= 1024
                if (unit == "m") n *= 1048576
                if (unit == "g") n *= 1073741824
                return (n <= 0 || n > max) ? max : n
            }
            { gsub(/[="]/, " ") }
            /^[ \t]*#/ { next }
            NF > 1 && !($1 in v) { v[$1] = $2 }
            END {
                file = bytes("MaxFileSize" in v ? v["MaxFileSize"] : "25M")
                scan = bytes("MaxScanSize" in v ? v["MaxScanSize"] : "100M")
                alert = tolower(v["AlertExceedsMax"])
                printf "%d %s %d\n", (file < scan ? file : scan),
                    (alert ~ /^(yes|true|1)$/ ? "yes" : "no"), v["MaxThreads"]
            }' <<< "$values"
    )
    if [[ "$SIZE_LIMIT" =~ ^[0-9]+$ ]]; then LIMIT_KNOWN=yes; else SIZE_LIMIT=$small; fi
    [[ "$max_threads" =~ ^[0-9]+$ ]] || max_threads=0

    # clamd reads its configuration only when it starts. If the file was changed
    # after that, it still uses the old values, and nobody here knows those.
    pid=$(pgrep -o -x clamd 2>/dev/null) || return 0
    age=$(ps -o etimes= -p "$pid" 2>/dev/null) || return 0
    changed=$(stat -L -c %Y -- "$CLAMD_CONF" 2>/dev/null) || return 0
    age=${age//[[:space:]]/}
    [[ "$age" =~ ^[0-9]+$ ]] || return 0
    printf -v now '%(%s)T' -1
    if [ $(( now - age )) -lt "$changed" ]; then
        echo "${YELLOW}Note:${RESET} $CLAMD_CONF was changed while clamd was running. The new values"
        echo "only apply after a restart of the service."
        LIMIT_KNOWN=no
        [ "$SIZE_LIMIT" -gt "$small" ] && SIZE_LIMIT=$small
    fi
    return 0
}

# ---------------------------------------------------------------------------
# Menus
# ---------------------------------------------------------------------------

show_main_menu() {
    echo
    echo "===================================="
    echo "   ${BOLD}ClamAV — interactive scan${RESET} v$VERSION"
    echo "===================================="
    echo "1) Scan the internal system (/)"
    echo "2) Scan an external drive"
    echo "3) Scan an arbitrary directory"
    echo "4) Quit"
    printf 'Choice: '
}

select_external_drive() {
    local media_path="/media/$APP_USER"
    [ -d "/run/media/$APP_USER" ] && media_path="/run/media/$APP_USER"

    if [ ! -d "$media_path" ]; then
        echo "No mount point found under /media/$APP_USER or /run/media/$APP_USER."
        return 1
    fi

    local drives=()
    # -print0 + mapfile -d '': tolerates spaces and special characters in names
    mapfile -t -d '' drives < <(find -H "$media_path" -mindepth 1 -maxdepth 1 -type d -print0)

    if [ "${#drives[@]}" -eq 0 ]; then
        echo "No mounted drives found under $media_path."
        return 1
    fi

    echo
    echo "Available drives:"
    local d PS3="Choice: "
    select d in "${drives[@]}" "Cancel"; do
        [ "${d:-}" = "Cancel" ] && return 1
        if [ -n "${d:-}" ]; then SCAN_PATH=$(physical_path "$d"); return 0; fi
        echo "Invalid selection."
    done
    # select only ends on EOF
    return 1
}

select_custom_path() {
    local input resolved
    input=$(ask_line "Enter path: ")
    [ -n "$input" ] || return 1

    # Drag & drop from a file manager pastes the path in quotes:
    # '/home/me/My Files'
    case "$input" in
        \'*\'|\"*\") input=${input:1:${#input}-2} ;;
    esac

    # Resolve a leading tilde ourselves — read does not expand it.
    # shellcheck disable=SC2088  # the tilde is intentional here: a pattern, not an expansion
    case "$input" in
        "~")   input="$HOME_DIR" ;;
        "~/"*) input="$HOME_DIR/${input#\~/}" ;;
    esac

    if [ ! -e "$input" ]; then
        echo "Path does not exist: $input"
        return 1
    fi

    # Work with the physical path from here on:
    #   * It is absolute. clamscan echoes every path exactly as it appears in
    #     the file list, and the parser only recognises lines starting with "/".
    #   * It names the object the user meant. In "link/../x" the kernel follows
    #     the link first and goes up from its TARGET; removing "link/.." from
    #     the text (realpath -s) can end up in an entirely different place.
    #   * Exclusions cannot be bypassed through a symlink.
    if ! resolved=$(realpath -e -- "$input" 2>/dev/null) || [ ! "$resolved" -ef "$input" ]; then
        echo "Path cannot be resolved: $input"
        return 1
    fi
    SCAN_PATH=$resolved
    if [ "$SCAN_PATH" != "$input" ] && [ "$SCAN_PATH" != "${input%/}" ]; then
        echo "Resolved to: $SCAN_PATH"
    fi
    return 0
}

# find cannot prune a directory it already starts below, so the rule "never
# scan pseudo filesystems" has to be applied to the start point itself.
scan_path_allowed() {
    local p
    for p in "${REMOVABLE_PATHS[@]}"; do
        is_below "$SCAN_PATH" "$(physical_path "$p")" && return 0
    done
    for p in "${PSEUDO_PATHS[@]}"; do
        if is_below "$SCAN_PATH" "$(physical_path "$p")"; then
            echo "${YELLOW}$SCAN_PATH is not scanned:${RESET} $p is a pseudo filesystem (see PSEUDO_PATHS)."
            return 1
        fi
    done
    return 0
}

# ---------------------------------------------------------------------------
# Progress bar
# ---------------------------------------------------------------------------

# Re-reads the terminal width at most once per second — the window may be
# resized during a long scan.
refresh_term_cols() {
    local size
    [ "$SECONDS" -eq "$COLS_CHECKED" ] && return 0
    COLS_CHECKED=$SECONDS
    size=$(stty size 2>/dev/null < /dev/tty) || return 0
    size=${size##* }
    if [[ "$size" =~ ^[0-9]+$ ]] && [ "$size" -gt 0 ]; then
        TERM_COLS=$size
    fi
    return 0
}

draw_progress_bar() {
    local progress=$1 total=$2 infected=$3
    local bar_length bar pad percent filled elapsed tail eta="" run_s
    LAST_DRAW=$SECONDS
    refresh_term_cols
    fmt_duration elapsed $(( SECONDS - SCAN_START ))
    # The clock for the estimate starts with the first result — otherwise
    # the 20–40 s clamscan spends loading its database would skew it.
    if [ "$progress" -gt 0 ] && [ "$FIRST_RESULT_AT" -lt 0 ]; then
        FIRST_RESULT_AT=$SECONDS
    fi

    if [ "$total" -gt 0 ]; then
        percent=$(( progress * 100 / total ))
        [ "$percent" -gt 100 ] && percent=100

        # Remaining time from the average speed so far. Only after 10 s of
        # results — earlier figures jump around too much to be useful.
        run_s=$(( SECONDS - FIRST_RESULT_AT ))
        if [ "$FIRST_RESULT_AT" -ge 0 ] && [ "$run_s" -ge 10 ] &&
           [ "$progress" -gt 0 ] && [ "$progress" -lt "$total" ]; then
            fmt_duration eta $(( run_s * (total - progress) / progress ))
            eta=", ~$eta left"
        fi
        printf -v tail ' (%d/%d) — %d hit(s) — %s%s' \
            "$progress" "$total" "$infected" "$elapsed" "$eta"

        # The line must stay narrower than the terminal: once it wraps, "\r"
        # only returns to the start of the wrapped part and every redraw
        # leaves a copy behind. Besides the bar it needs "[", "] ", "100%",
        # the tail and one spare column.
        bar_length=$(( TERM_COLS - ${#tail} - 8 ))
        [ "$bar_length" -gt 40 ] && bar_length=40

        if [ "$bar_length" -ge 10 ]; then
            filled=$(( progress * bar_length / total ))
            [ "$filled" -gt "$bar_length" ] && filled=$bar_length
            printf -v bar '%*s' "$filled" ''
            printf -v pad '%*s' "$(( bar_length - filled ))" ''
            printf '\r%s[%s%s%s%s%s] %s%3d%%%s%s' \
                "$CLREOL" "$GREEN" "${bar// /#}" "$GRAY" "${pad// /-}" "$RESET" \
                "$YELLOW" "$percent" "$RESET" "$tail"
        else
            # too narrow for a bar: numbers only — drop the estimate if
            # even that is too long, and cut to the terminal width last
            printf -v tail '%3d%%%s' "$percent" "$tail"
            if [ "${#tail}" -ge "$TERM_COLS" ] && [ -n "$eta" ]; then
                printf -v tail '%3d%% (%d/%d) — %d hit(s) — %s' \
                    "$percent" "$progress" "$total" "$infected" "$elapsed"
            fi
            printf '\r%s%s' "$CLREOL" "${tail:0:TERM_COLS-1}"
        fi
    else
        printf '\r%s%s%d%s files scanned — %d hit(s) — %s' \
            "$CLREOL" "$YELLOW" "$progress" "$RESET" "$infected" "$elapsed"
    fi
}

# ---------------------------------------------------------------------------
# Build the file list
# ---------------------------------------------------------------------------

# Both scanners get an explicit list instead of the raw path:
#   * clamdscan cannot exclude directories on its own — without a list it
#     walks into /proc/kcore and hangs there.
#   * The list also provides the total count for the percentage display, so
#     no second directory traversal is needed.
# Sets ACTIVE_EXCLUDES: pseudo filesystems, EXCLUDE_PATHS, SNAPSHOT_PATHS,
# active swap files (swapped-out memory, usually several GB) and our own
# quarantine (its contents would be reported again on every scan). If
# the scan starts inside one of them, the explicit choice wins — for pseudo
# filesystems scan_path_allowed has only let removable media through.
collect_excludes() {
    local p type
    local -a swap=()
    while read -r p type _; do
        # blanks in the path are written as \040 there
        [ "$type" = file ] && printf -v p '%b' "$p" && swap+=( "$p" )
    done 2>/dev/null < /proc/swaps

    ACTIVE_EXCLUDES=()
    for p in "$WORK_DIR" "${PSEUDO_PATHS[@]}" "${EXCLUDE_PATHS[@]}" \
             "${SNAPSHOT_PATHS[@]}" "${swap[@]}" "$QUARANTINE_PATH"; do
        [ -n "$p" ] || continue
        # SCAN_PATH is physical, so find only ever reports physical paths. An
        # exclusion that runs through a symlink would never match.
        p=$(physical_path "$p")
        p=${p%/}
        [ -n "$p" ] || continue
        is_below "$SCAN_PATH" "$p" && continue
        ACTIVE_EXCLUDES+=( "$p" )
    done
}

# path_is_excluded PATH -> 0 if PATH is one of ACTIVE_EXCLUDES or below one
path_is_excluded() {
    local p
    for p in "${ACTIVE_EXCLUDES[@]}"; do
        is_below "$1" "$p" && return 0
    done
    return 1
}

# glob_escape VAR STRING  -> VAR = STRING as a pattern that matches only itself
# find -path takes a pattern: without this "Music[1]" would not match the
# folder of that name, but "Music1".
glob_escape() {
    local e=$2
    e=${e//\\/\\\\}
    e=${e//\*/\\*}
    e=${e//\?/\\?}
    e=${e//\[/\\[}
    printf -v "$1" '%s' "$e"
}

# On Btrfs every subvolume has its own device number, so "-xdev" also stops
# at subvolumes that Fedora or openSUSE mount from the SAME filesystem, such
# as /home, /var or /opt — a system scan would silently leave them out.
# Sets SAME_FS_ROOTS to those mount points; build_file_list adds them as
# extra start points, each again with -xdev, so subvolumes that are only
# nested (snapper snapshots, Docker's btrfs storage) still stay out.
find_same_fs_mounts() {
    local fstype root_id target id fsroot dev parent_dev
    SAME_FS_ROOTS=()
    check_command findmnt || return 0

    read -r fstype root_id < <(findmnt -rn -o FSTYPE,MAJ:MIN -T "$SCAN_PATH" 2>/dev/null)
    [ "${fstype:-}" = btrfs ] && [ -n "${root_id:-}" ] || return 0

    # findmnt -r escapes blanks and special characters as \xHH — printf %b
    # turns them back. All subvolumes of one Btrfs share the same MAJ:MIN in
    # the mount table (st_dev differs only per subvolume).
    while read -r target id fsroot; do
        [ "$id" = "$root_id" ] || continue
        printf -v target '%b' "$target"
        printf -v fsroot '%b' "$fsroot"
        [ "$target" = "$SCAN_PATH" ] && continue
        case "$target" in
            "${SCAN_PATH%/}"/*) ;;
            *) continue ;;                   # not below the scan path
        esac
        case "$target/ $fsroot/" in
            */.snapshots/*) continue ;;      # snapper snapshots
        esac
        path_is_excluded "$target" && continue
        # Only if find would NOT descend on its own: a bind mount of the same
        # subvolume has the device number of its parent and is reached anyway.
        dev=$(stat -c %d -- "$target" 2>/dev/null) || continue
        parent_dev=$(stat -c %d -- "$(dirname -- "$target")" 2>/dev/null) || continue
        [ "$dev" != "$parent_dev" ] || continue
        SAME_FS_ROOTS+=( "$target" )
    done < <(findmnt -rn -o TARGET,MAJ:MIN,FSROOT 2>/dev/null)
}

build_file_list() {
    local -a find_opts=() prune=()
    local p counts line find_rc explained=false

    collect_excludes
    SAME_FS_ROOTS=(); MEDIA_ROOTS=(); LIST_ERRORS=()
    if [ "$CROSS_DEVICE" = false ]; then
        # With -xdev the scan stays on the filesystem holding SCAN_PATH —
        # plus its mounted Btrfs subvolumes (see find_same_fs_mounts).
        find_opts+=( -xdev )
        find_same_fs_mounts
    else
        # "Mounted filesystems" includes USB drives. Where they live below
        # /run, which is excluded, they need a start point of their own.
        for p in "${REMOVABLE_PATHS[@]}"; do
            p=$(physical_path "$p")
            [ -d "$p" ] && is_below "$p" "$SCAN_PATH" && path_is_excluded "$p" &&
                MEDIA_ROOTS+=( "$p" )
        done
    fi

    for p in "${ACTIVE_EXCLUDES[@]}"; do
        glob_escape p "$p"
        prune+=( -path "$p" -o )
    done
    # drop the trailing "-o" again
    unset 'prune[${#prune[@]}-1]'

    # One pass, several outcomes:
    #   * readable files             -> written to the file list (-fprint);
    #     those too large for the scanner to one of the other two lists
    #   * unreadable files and dirs  -> one "f"/"d" line each on stdout
    #   * names with a line break    -> one "n" line; in a file list they would
    #     turn into two wrong paths
    # The lines are counted, so the summary can say how much was skipped.
    # LC_ALL=C: find's error messages are evaluated below.
    counts=$(
        {
            LC_ALL=C find -H "$SCAN_PATH" "${SAME_FS_ROOTS[@]}" "${MEDIA_ROOTS[@]}" "${find_opts[@]}" \
                \( "${prune[@]}" \) -prune -o \
                -type d \( ! -readable -o ! -executable \) -printf 'd\n' -prune -o \
                -type f -path $'*\n*' -printf 'n\n' -o \
                -type f \( ! -readable -printf 'f\n' -o \
                    -size "+$(( MAX_FILE_MB * 1048576 ))c" -fprint "$HUGE_LIST" -o \
                    -size "+${SIZE_LIMIT}c" -fprint "$BIG_LIST" -o \
                    -fprint "$FILE_LIST" \) \
                2> "$WORK_DIR/find.err"
            printf 'rc=%d\n' "$?"
        } | awk '/^rc=/ { rc = substr($0, 4); next }
                 { n[$0]++ }
                 END { printf "%d %d %d %s\n", n["f"], n["d"], n["n"], rc }'
    )
    read -r SKIPPED_FILES SKIPPED_DIRS SKIPPED_NAMES find_rc <<< "$counts"
    [[ "$SKIPPED_FILES" =~ ^[0-9]+$ ]] || SKIPPED_FILES=0
    [[ "$SKIPPED_DIRS"  =~ ^[0-9]+$ ]] || SKIPPED_DIRS=0
    [[ "$SKIPPED_NAMES" =~ ^[0-9]+$ ]] || SKIPPED_NAMES=0

    # On a running system find rarely gets through without any complaint, so
    # its exit code alone says little. What counts is the reason.
    while IFS= read -r line; do
        explained=true
        case "$line" in
            ""|"find: warning: "*|*": No such file or directory")
                : # vanished while find was running — nothing left to scan
                ;;
            *": Permission denied")
                # Typically FUSE mounts of other users (sshfs, AppImages), which
                # not even root may look at. With -xdev they are out of scope.
                p=${line#find: ?}; p=${p%?: Permission denied}
                [ "$CROSS_DEVICE" = false ] &&
                    findmnt -rn -M "$p" >/dev/null 2>&1 && continue
                SKIPPED_DIRS=$(( SKIPPED_DIRS + 1 ))
                ;;
            *)  # read error, no space left for the list, ...
                LIST_ERRORS+=( "${line#find: }" )
                ;;
        esac
    done < "$WORK_DIR/find.err"
    if [ "${find_rc:-}" != 0 ] && [ "$explained" = false ]; then
        LIST_ERRORS+=( "find ended with exit code ${find_rc:-?}" )
    fi
    [ -e "$SCAN_PATH" ] || LIST_ERRORS+=( "'$SCAN_PATH' no longer exists" )
}

# ---------------------------------------------------------------------------
# Evaluating the scanner output (shared by both scan paths)
# ---------------------------------------------------------------------------

# Classifies one output line of clamscan/clamdscan.
#   $1 = the line (CR already stripped), $2 = its source (chunk file or
#        "serial"), used to track the summary block separately per source.
# Sets LINE_PATH (the file concerned, if any) and LINE_KIND:
#   ok       a file is done, nothing found
#   found    a file is done, detection
#   error    a file is done, but could not be checked
#   limit    a file is done, but a limit kept it from being checked completely
#   detail   belongs to a file that has already been counted, or unknown
#   problem  error message about the scan as such, not about one file
#   notice   our own message about an aborted chunk
#   ignore   start-up, status and summary lines
# Per file exactly one line is "ok", "found", "error" or "limit" — this keeps
# "scanned X of Y" correct. IN_SUMMARY and LAST_PATH belong to perform_scan
# (bash scoping: a function sees the "local" variables of every function it
# was called from).
classify_line() {
    local line=$1 src=$2
    LINE_KIND=ignore; LINE_PATH=""
    # The anchor matters: a file may have "SCAN SUMMARY" in its NAME, and its
    # detection must not be swallowed.
    case "$line" in
        -*"SCAN SUMMARY"*) IN_SUMMARY[$src]=true;  return ;;
        "Time:"*)          IN_SUMMARY[$src]=false; return ;;
        /*:\ *)            IN_SUMMARY[$src]=false ;;
    esac
    [ "${IN_SUMMARY[$src]:-false}" = true ] && return

    case "$line" in
        "CHUNK ABORTED ("*|"Stopped at:"*|"Full chunk list"*)
            LINE_KIND=notice ;;
        # Regular results first: a file that merely has "ERROR" or
        # "Can't open" in its NAME must not be counted as a read error.
        /*": OK"|/*": Empty file"|/*": Excluded"|/*": Symbolic link"|/*": Not supported file type")
            LINE_KIND=ok;    LINE_PATH=${line%: *} ;;
        /*": "*" FOUND")
            LINE_KIND=found; LINE_PATH=${line%: *}
            # Not a virus but the notice that a limit was reached. Only the text
            # after the LAST ": " is the name of the signature — anything
            # before that may be a file name.
            case "${line##*: }" in
                Heuristics.Limits.Exceeded*) LINE_KIND=limit ;;
            esac
            ;;
        # What --move and --remove did with a detection just reported
        /*": moved to '"*|/*": Removed.")
            LINE_KIND=detail ;;
        # Everything else about a single file is an error: "Access denied",
        # "Failed to open file", "No such file or directory", "... ERROR"
        /*": "*)
            LINE_KIND=error; LINE_PATH=${line%: *} ;;
        "WARNING: /"*": "*)
            LINE_KIND=error; LINE_PATH=${line#WARNING: }; LINE_PATH=${LINE_PATH%: *} ;;
        "ERROR: Can't access file /"*)
            LINE_KIND=error; LINE_PATH=${line#"ERROR: Can't access file "} ;;
        ERROR*|"WARNING: Can't "*)
            LINE_KIND=problem ;;
        # The progress bar for loading the database starts with an escape code
        $'\e'*|LibClamAV*|WARNING*|Loading*|"Session terminated"*|"Start Date:"*|"End Date:"*|"")
            ;;
        *)  LINE_KIND=detail ;;
    esac

    # clamscan reports a vanished file twice: "X: No such file or directory"
    # and "WARNING: X: Can't access file".
    if [ "$LINE_KIND" = error ] && [ "$LINE_PATH" = "${LAST_PATH[$src]:-}" ]; then
        LINE_KIND=detail
    elif [ -n "$LINE_PATH" ]; then
        LAST_PATH[$src]=$LINE_PATH
    fi
}

# file_is_gone PATH  -> 0 if the file no longer exists. A directory that we may
# not look into does not prove that.
file_is_gone() {
    local err
    [ -e "$1" ] && return 1
    err=$(LC_ALL=C stat -- "$1" 2>&1 >/dev/null) && return 1
    case "$err" in
        *": No such file or directory"|*": Not a directory") return 0 ;;
    esac
    return 1
}

# Mount points with their device number, one line per mount
list_mounts() {
    awk '{ print $3, $5 }' /proc/self/mountinfo 2>/dev/null | LC_ALL=C sort -u
}

# If a USB drive is unplugged in the middle of a scan, all files on it "vanish" at
# once. They have not been deleted, they are merely unchecked. Sets LOST_FILES to
# the number of vanished files whose mount point was there when the files were
# collected ($WORK_DIR/mounts) and is missing now.
count_lost_files() {
    local target
    LOST_FILES=0
    [ "${#GONE_PATHS[@]}" -gt 0 ] || return 0
    while read -r _ target; do
        printf '%b\n' "$target"
    done < <(LC_ALL=C comm -23 "$WORK_DIR/mounts" <(list_mounts)) > "$WORK_DIR/unmounted"
    [ -s "$WORK_DIR/unmounted" ] || return 0
    LOST_FILES=$(printf '%s\n' "${GONE_PATHS[@]}" | LC_ALL=C awk '
        FNR == NR { unmounted[$0]; next }
        {
            for (p = $0; p != ""; sub(/\/[^\/]*$/, "", p))
                if (p in unmounted) { n++; break }
        }
        END { print n + 0 }' "$WORK_DIR/unmounted" -)
}

# note_rc SOURCE CODE  -> takes the exit code of one scanner run into account
# rc is the highest of all. bad_rc leaves out a 2 ("there were errors") if files
# vanished during that run: then this is the reason, and not a gap.
note_rc() {
    [ "$2" -gt "$rc" ] && rc=$2
    [ "$2" -eq 2 ] && [ -n "${GONE_IN[$1]:-}" ] && return 0
    [ "$2" -gt "$bad_rc" ] && bad_rc=$2
    return 0
}

# Counts, shows and logs one output line (parameters as in classify_line).
# Updates scanned/infected/errors/limited/problems/last_file/log_ok/GONE_IN of
# perform_scan and GONE_PATHS.
handle_output_line() {
    local line=$1 color="" show=false
    classify_line "$line" "$2"

    # On a live system files are deleted all the time. What is no longer there
    # does not have to be checked either.
    # Only with these messages it is certain where the path ends. With an
    # unknown one LINE_PATH might be a path that never existed.
    case "$LINE_KIND:$line" in
        "error:ERROR: Can't access file /"*|error:*": Can't access file"|\
        error:*": No such file or directory"|error:*": Failed to open file")
            if file_is_gone "$LINE_PATH"; then
                LINE_KIND=gone
                line="Vanished during the scan: $LINE_PATH"
            fi
            ;;
    esac

    case "$LINE_KIND" in
        ignore) return ;;
        found)  infected=$(( infected + 1 )); color=$RED; show=true ;;
        error)  errors=$(( errors + 1 )) ;;
        gone)   GONE_PATHS+=( "$LINE_PATH" ); GONE_IN[$2]=$LINE_PATH ;;
        limit)
            limited=$(( limited + 1 ))
            line=${line##*Heuristics.Limits.Exceeded}; line=${line% FOUND}
            line="Not checked completely (${line#.}): $LINE_PATH"
            ;;
        detail) # the second line about a vanished file
            [ -n "$LINE_PATH" ] && [ "$LINE_PATH" = "${GONE_IN[$2]:-}" ] && return ;;
        notice) color=$YELLOW; show=true ;;
        problem)
            problems=$(( problems + 1 )); color=$YELLOW
            # A clamd that has died causes one message per file: the first
            # few are enough on screen, the rest goes to the log. But always
            # show a detection that could not be moved or deleted.
            case "$line" in
                "ERROR: Can't "*) show=true ;;
                *) [ "$problems" -le 3 ] && show=true ;;
            esac
            ;;
    esac
    case "$LINE_KIND" in
        ok|found|error|limit|gone) scanned=$(( scanned + 1 )); last_file=$LINE_PATH ;;
    esac
    [ "$LINE_KIND" = ok ] && return

    [ "$show" = true ] && printf '\r%s%s%s%s\n' "$CLREOL" "$color" "$line" "$RESET"
    printf '%s\n' "$line" >> "$RESULTS_FILE" 2>/dev/null || log_ok=false
}

# ---------------------------------------------------------------------------
# Quarantine
# ---------------------------------------------------------------------------

# Creates the quarantine folder and checks that it is really usable. ClamAV
# refuses to scan at all with an unusable --move target, so this has to be
# clear before the scan and not after collecting several 100,000 files.
prepare_quarantine() {
    local dir=$QUARANTINE_PATH probe
    if [ ! -d "$dir" ]; then
        if [ -e "$dir" ] || [ -L "$dir" ]; then
            echo "${YELLOW}$dir exists, but is not a directory.${RESET}"
            return 1
        fi
        mkdir -p -- "$dir" 2>/dev/null ||
            { as_root mkdir -p -- "$dir" && as_root chown "$EUID" -- "$dir"; }
    fi
    # Behind a symlink (quarantine on another disk) the permissions are the
    # user's business — as root we would otherwise change a foreign directory.
    if [ ! -L "$dir" ]; then
        chmod 700 -- "$dir" 2>/dev/null || as_root chmod 700 -- "$dir"
        [ "$EUID" -eq 0 ] && chown "$APP_USER:" -- "$dir" 2>/dev/null
    fi
    # The only check that also covers read-only and full filesystems
    if ! probe=$(mktemp "$dir/.write_test.XXXXXX" 2>/dev/null); then
        echo "${YELLOW}$dir is not writable.${RESET}"
        return 1
    fi
    rm -f -- "$probe"
    return 0
}

# ---------------------------------------------------------------------------
# The actual scan
# ---------------------------------------------------------------------------

perform_scan() {
    local flags=() use_clamdscan=false total=0 ans action confirm
    local big=0 huge=0 big_scan=false acting=false max_threads=0 limit max_size

    # reset the state of a previous scan in this session
    QUARANTINE_DIR=""; RESULTS_FILE=""; GONE_PATHS=(); LOST_FILES=0

    update_signatures

    # --- What to do with detections -----------------------------------------
    echo
    echo "What should happen to infected files?"
    echo "  1) Report only (recommended)"
    echo "  2) Move to quarantine"
    echo "  3) Delete (${RED}irreversible${RESET})"
    action=$(ask_line "Choice [1]: ")
    case "${action:-1}" in
        2)
            if prepare_quarantine; then
                QUARANTINE_DIR="$QUARANTINE_PATH"
                flags+=( "--move=$QUARANTINE_DIR" )
                echo "Detections will be moved to $QUARANTINE_DIR."
            else
                echo "Quarantine not available — reporting only."
            fi
            ;;
        3)
            echo
            echo "${RED}${BOLD}Warning:${RESET} ClamAV produces false positives on a regular basis."
            echo "Deleting during a system scan can destroy perfectly good system files."
            confirm=$(ask_line "Type DELETE to confirm: ")
            if [ "$confirm" = "DELETE" ]; then
                flags+=( --remove )
                echo "Detections will be deleted."
            else
                echo "Not confirmed — reporting only."
            fi
            ;;
        *)
            echo "Detections will only be logged."
            ;;
    esac
    [ "${#flags[@]}" -gt 0 ] && acting=true

    # --- Daemon or standalone process ---------------------------------------
    if check_command clamdscan; then
        echo
        if ask_yes_no "Use clamdscan (daemon, considerably faster)?" y; then
            if start_clamd_if_needed; then
                use_clamdscan=true
            else
                echo "Falling back to clamscan."
            fi
        fi
    fi
    if [ "$use_clamdscan" = false ] && ! check_command clamscan; then
        echo "${RED}Neither a reachable clamd nor clamscan is available. Aborting.${RESET}"
        return 1
    fi

    if ! WORK_DIR=$(mktemp -d) || ! : > "$WORK_DIR/files"; then
        echo "${RED}Cannot write to the temp directory. Aborting.${RESET}"
        return 1
    fi
    FILE_LIST="$WORK_DIR/files"
    BIG_LIST="$WORK_DIR/big"
    HUGE_LIST="$WORK_DIR/huge"
    SIZE_LIMIT=$(( MAX_FILE_MB * 1048576 ))
    fmt_size max_size "$SIZE_LIMIT"

    # --- Scanner-specific options -------------------------------------------
    if [ "$use_clamdscan" = false ]; then
        echo
        ask_yes_no "Skip archives (faster, but incomplete)?" n &&
            flags+=( --scan-archive=no )

        # The default is 100 MB — larger files would be skipped silently
        flags+=( "--max-filesize=${MAX_FILE_MB}M" "--max-scansize=${MAX_FILE_MB}M" )
        # Otherwise clamscan reports archives with too much in them and files that
        # take too long as OK. With this option they count as detections — and
        # would therefore be moved or deleted as well.
        [ "$acting" = false ] && flags+=( --alert-exceeds-max=yes )
        flags+=( --stdout )
    else
        # clamdscan knows neither --exclude-dir nor --max-filesize; those
        # limits live in /etc/clamav/clamd.conf. Exclusions are handled by the
        # file list. No -m: multiscan opens a very large number of file
        # descriptors within a SINGLE connection and is the most likely cause
        # of hangs. Parallelism comes from several independent clamdscan
        # processes instead (see THREADS below) — each holding only one
        # descriptor at a time, which is exactly the model clamd's MaxThreads
        # is designed for.
        read_clamd_conf
        if [ "$acting" = true ] && [ "$ALERT_EXCEEDS" = yes ]; then
            echo "${YELLOW}Note:${RESET} according to $CLAMD_CONF clamd also reports files as detections"
            echo "that are merely too large (AlertExceedsMax). To keep them from being moved or"
            echo "deleted, detections are only reported."
            flags=(); acting=false; QUARANTINE_DIR=""
        fi
        flags+=( --fdpass --stdout )

        # --- Parallelism: detect thread count automatically -------------------
        local detected
        detected=$(nproc 2>/dev/null || echo 1)
        echo
        ans=$(ask_line "Parallel clamdscan connections [detected: $detected]: ")
        if [[ "$ans" =~ ^[0-9]+$ ]] && [ "$ans" -ge 1 ]; then
            THREADS="$ans"
        else
            THREADS="$detected"
        fi
        echo "Using $THREADS parallel connections."

        # Best-effort hint in case clamd itself allows fewer concurrent
        # connections (MaxThreads in clamd.conf). If that file is not readable,
        # the hint is simply skipped.
        if [ "$max_threads" -gt 0 ] && [ "$THREADS" -gt "$max_threads" ]; then
            echo "${YELLOW}Note:${RESET} according to $CLAMD_CONF clamd allows only $max_threads concurrent"
            echo "connections (MaxThreads). Excess requests are queued, not rejected — so this"
            echo "works, but it will not actually use all $THREADS connections at once."
        fi

        # --- Files above the limit of clamd -----------------------------------
        # Ask now and not after collecting the files: by then nobody may be
        # sitting in front of the screen any more.
        fmt_size limit "$SIZE_LIMIT"
        if [ "$SIZE_LIMIT" -lt $(( MAX_FILE_MB * 1048576 )) ]; then
            echo
            if [ "$LIMIT_KNOWN" = yes ]; then
                echo "clamd only checks files up to $limit (MaxFileSize and MaxScanSize in $CLAMD_CONF)."
            else
                echo "The size limit of clamd could not be determined — assuming $limit."
            fi
            if ! check_command clamscan; then
                echo "Larger files are counted but not checked: this would need clamscan."
            else
                [ "$acting" = true ] &&
                    echo "Detections in larger files are only reported, not moved or deleted."
                ask_yes_no "Check larger files with clamscan at the end (may take long)?" y && big_scan=true
            fi
        fi
    fi
    fmt_size limit "$SIZE_LIMIT"

    # --- Scope ---------------------------------------------------------------
    echo
    if ask_yes_no "Also scan mounted filesystems (e.g. a separate /home partition, USB)?" n; then
        CROSS_DEVICE=true
    else
        CROSS_DEVICE=false
    fi

    # --- File list -----------------------------------------------------------
    echo
    echo "Collecting files (may take a while on large volumes) ..."
    : > "$BIG_LIST"
    : > "$HUGE_LIST"
    list_mounts > "$WORK_DIR/mounts"
    build_file_list

    # A list that stops in the middle of a path must not be used: the rest of
    # that path may be the name of a directory, and ClamAV would scan (and
    # move or delete) everything in there.
    if [ -n "$(tail -q -c 1 "$FILE_LIST" "$BIG_LIST" "$HUGE_LIST" 2>&1)" ]; then
        echo "${RED}The file list could not be written completely (temp directory full?) — nothing was scanned.${RESET}"
        return 1
    fi

    # total: for the chosen scanner, todo: including the second scan, found: all
    local todo found size_notes=()
    total=$(wc -l < "$FILE_LIST")
    big=$(wc -l < "$BIG_LIST")
    huge=$(wc -l < "$HUGE_LIST")
    found=$(( total + big + huge ))
    todo=$total
    [ "$big" -eq 0 ] && big_scan=false
    if [ "$big_scan" = true ]; then
        todo=$(( total + big ))
        size_notes+=( "Of these above $limit, checked with clamscan at the end: $big files" )
    elif [ "$big" -gt 0 ]; then
        size_notes+=( "Above $limit, not checked by clamd: $big files" )
    fi
    [ "$huge" -gt 0 ] &&
        size_notes+=( "Above $max_size, too large for ClamAV: $huge files" )
    if [ "${#SAME_FS_ROOTS[@]}" -gt 0 ]; then
        echo "Including Btrfs subvolumes of the same filesystem: ${SAME_FS_ROOTS[*]}"
    fi
    if [ "${#MEDIA_ROOTS[@]}" -gt 0 ]; then
        echo "Including removable media below: ${MEDIA_ROOTS[*]}"
    fi
    echo "To be scanned: $todo files"
    [ "${#size_notes[@]}" -gt 0 ] && printf '%s\n' "${size_notes[@]}"
    if [ $(( SKIPPED_FILES + SKIPPED_DIRS )) -gt 0 ]; then
        echo "${YELLOW}Not readable, skipped:${RESET} $SKIPPED_FILES files, $SKIPPED_DIRS directories"
    fi
    if [ "$SKIPPED_NAMES" -gt 0 ]; then
        echo "${YELLOW}Line break in the name, skipped:${RESET} $SKIPPED_NAMES files"
    fi
    if [ "${#LIST_ERRORS[@]}" -gt 0 ]; then
        echo "${YELLOW}Warning:${RESET} the file list is incomplete (${#LIST_ERRORS[@]} errors):"
        printf '  %s\n' "${LIST_ERRORS[@]:0:3}"
    fi
    if [ "$found" -eq 0 ]; then
        if [ "${#LIST_ERRORS[@]}" -gt 0 ]; then
            echo "${RED}Collecting the files failed — nothing was scanned.${RESET}"
            return 1
        fi
        echo "Nothing to scan."
        return 0
    fi

    # --- Split into chunks (clamdscan only) ------------------------------------
    # Before anything is started: a scan with an incomplete set of chunks
    # would leave out files.
    local -a CHUNKS=()
    if [ "$use_clamdscan" = true ] && [ "$total" -gt 0 ]; then
        CHUNK_DIR="$WORK_DIR/chunks"
        # -a 4: suffix length 4 instead of 2 — otherwise split gives up after
        # 676 chunks (roughly 1.35 million files).
        if mkdir "$CHUNK_DIR" &&
           split -a 4 -l "$CHUNK_SIZE" "$FILE_LIST" "$CHUNK_DIR/part_"; then
            # The set of chunks is fixed from here on. "part_????" matches only
            # the chunks themselves (4-letter suffix), not their .out/.rc/.pid
            # files created later.
            CHUNKS=( "$CHUNK_DIR"/part_???? )
        fi
        if [ ! -f "${CHUNKS[0]:-}" ]; then
            echo "${RED}The file list could not be split into chunks — nothing was scanned.${RESET}"
            return 1
        fi
    fi

    # --- Log file ------------------------------------------------------------
    if ! new_file RESULTS_FILE "clamav_scan_$(date +%Y%m%d_%H%M%S)" .log; then
        echo "${RED}Cannot create a log file in $HOME_DIR. Aborting.${RESET}"
        return 1
    fi
    {
        echo "ClamAV scan started: $(date)"
        echo "Script version: $VERSION"
        echo "Path:     $SCAN_PATH"
        echo "Scope:    $([ "$CROSS_DEVICE" = true ] && echo "including mounted filesystems" || echo "own filesystem only (-xdev)")"
        [ "${#SAME_FS_ROOTS[@]}" -gt 0 ] && echo "Subvols:  ${SAME_FS_ROOTS[*]}"
        [ "${#MEDIA_ROOTS[@]}" -gt 0 ] && echo "Media:    ${MEDIA_ROOTS[*]}"
        echo "Scanner:  $([ "$use_clamdscan" = true ] && echo clamdscan || echo clamscan)"
        echo "Flags:    ${flags[*]}"
        [ "$use_clamdscan" = true ] && echo "Threads:  $THREADS"
        echo "Files:    $todo"
        [ "${#size_notes[@]}" -gt 0 ] && printf '%s\n' "${size_notes[@]}"
        echo "Skipped:  $SKIPPED_FILES files, $SKIPPED_DIRS directories (not readable)"
        [ "$SKIPPED_NAMES" -gt 0 ] && echo "Skipped:  $SKIPPED_NAMES files (line break in the name)"
        [ "${#LIST_ERRORS[@]}" -gt 0 ] && printf 'Error while collecting: %s\n' "${LIST_ERRORS[@]}"
        echo "-------------------------------------------"
    } 2>/dev/null >> "$RESULTS_FILE" || {
        echo "${RED}The log cannot be written (disk full?): $RESULTS_FILE — nothing was scanned.${RESET}"
        rm -f -- "$RESULTS_FILE"
        return 1
    }

    local scanned=0 infected=0 errors=0 limited=0 problems=0 last_file="" scanner
    local LINE_KIND="" LINE_PATH="" log_ok=true started=$SECONDS
    local -A IN_SUMMARY=() LAST_PATH=() GONE_IN=()
    scanner=clamscan
    [ "$use_clamdscan" = true ] && scanner=clamdscan

    echo
    [ "$use_clamdscan" = false ] && [ "$total" -gt 0 ] &&
        echo "Loading signature database (takes 20–40 seconds) ..."
    echo "Scan running — press Ctrl+C to abort."
    printf '%s' "$HIDE"

    local rc=0 bad_rc=0 chunk v lost_chunks=0

    # --- Serial clamscan path -------------------------------------------------
    # clamscan reloads the signature database on every start, so a single call
    # with the complete list is the right thing here; unlike with clamdscan
    # there is nothing to parallelise without paying for RAM and load time
    # several times over.
    run_clamscan() {
        local c
        printf -v c '%q ' clamscan "$@"
        if check_command script; then
            SHELL="$BASH" script -qfec "$c" /dev/null < /dev/null
        else
            stdbuf -oL clamscan "$@" < /dev/null
        fi
    }

    # scan_serially LIST SOURCE OPTIONS...  (SOURCE as in classify_line)
    scan_serially() {
        local list=$1 src=$2 count before=$scanned
        local line rc_read partial="" quiet_since=$SECONDS stalls=0
        shift 2
        count=$(wc -l < "$list")
        RC_FILE="$WORK_DIR/rc"
        rm -f -- "$RC_FILE"
        last_file=""; SCAN_START=$SECONDS; FIRST_RESULT_AT=-1

        # read -t 1: returns an exit code > 128 on timeout and 1 on EOF. The
        # short timeout keeps the elapsed time ticking while clamscan loads
        # its database or works through a large file, and after 2 minutes
        # without any output it becomes visible that clamscan is stuck on a
        # file, instead of the bar simply freezing without comment.
        while :; do
            IFS= read -r -t 1 line; rc_read=$?
            if [ "$rc_read" -gt 128 ]; then
                # On a timeout read keeps a partially received line in $line —
                # hold on to it until the rest arrives.
                partial+=$line
                if (( SECONDS - quiet_since >= 120 )); then
                    quiet_since=$SECONDS
                    stalls=$(( stalls + 1 ))
                    printf '\r%s%sNo output for 2 minutes (#%d) — last file: %s%s\n' \
                        "$CLREOL" "$YELLOW" "$stalls" "${last_file:-?}" "$RESET"
                fi
                draw_progress_bar $(( scanned - before )) "$count" "$infected"
                continue
            fi
            [ "$rc_read" -ne 0 ] && break

            line=$partial$line; partial=""
            quiet_since=$SECONDS
            handle_output_line "${line%$'\r'}" "$src"

            # redraw every 20 files, and at least once per second
            if (( scanned % 20 == 0 || SECONDS != LAST_DRAW )); then
                draw_progress_bar $(( scanned - before )) "$count" "$infected"
            fi
        done < <( { run_clamscan "$@" "--file-list=$list"; { echo "$?" > "$RC_FILE"; } 2>/dev/null; } 2>&1 )

        v=$(cat "$RC_FILE" 2>/dev/null)
        if [[ "$v" =~ ^[0-9]+$ ]]; then
            note_rc "$src" "$v"
        else
            note_rc status 2        # ended without a status
        fi
        draw_progress_bar $(( scanned - before )) "$count" "$infected"
        printf '\n'
    }

    if [ "$total" -eq 0 ]; then
        :   # nothing but oversized files found
    elif [ "$use_clamdscan" = false ]; then
        scan_serially "$FILE_LIST" serial "${flags[@]}"
    else
        SCAN_START=$SECONDS; FIRST_RESULT_AT=-1
        # --- Parallel clamdscan path ------------------------------------------
        # Each worker scans exactly one chunk over its own connection and
        # writes to its own output file rather than to a shared stdout —
        # otherwise lines from several concurrently writing processes could
        # interleave mid-line. "wait -n" keeps at most $THREADS workers alive
        # at a time without requiring GNU parallel or xargs -P.
        run_scanner_parallel() {
            local chunk c active=0
            for chunk in "${CHUNKS[@]}"; do
                (
                    local wrc tpid done_n=0 total_n suspect saved="" ln reason=""
                    printf -v c '%q ' "$scanner" "${flags[@]}" "--file-list=$chunk"

                    # Start in the background and record the PID so the monitor
                    # can terminate this specific chunk if it stalls.
                    # SHELL: 'script' runs the command through $SHELL, and the
                    # %q quoting above is bash syntax — with fish or another
                    # login shell it could be misread.
                    if check_command script; then
                        SHELL="$BASH" timeout -k 30 "$BATCH_TIMEOUT" script -qfec "$c" /dev/null \
                            < /dev/null > "$chunk.out" 2>&1 &
                    else
                        timeout -k 30 "$BATCH_TIMEOUT" stdbuf -oL "$scanner" \
                            "${flags[@]}" "--file-list=$chunk" < /dev/null > "$chunk.out" 2>&1 &
                    fi
                    tpid=$!
                    echo "$tpid" > "$chunk.pid"
                    wait "$tpid"
                    wrc=$?
                    rm -f "$chunk.pid"

                    # Aborted? The stall marker written by the monitor is the
                    # reliable signal — the exit code after a kill depends on
                    # how script and the shell report the signal. Without the
                    # marker, 124 (or 137 if timeout needed SIGKILL) means the
                    # absolute upper bound. Anything else is a normal end.
                    if [ -f "$chunk.stalled" ]; then
                        reason="no progress for ${STALL_TIMEOUT}s"
                    elif [ "$wrc" -eq 124 ] || [ "$wrc" -eq 137 ]; then
                        reason="absolute time limit reached"
                    fi
                    if [ -n "$reason" ]; then
                        # Count the files that finished. The next line of the
                        # chunk list is where it got stuck.
                        while IFS= read -r ln; do
                            classify_line "${ln%$'\r'}" "$chunk"
                            case "$LINE_KIND" in
                                ok|found|error|limit) done_n=$(( done_n + 1 )) ;;
                            esac
                        done < "$chunk.out"
                        total_n=$(wc -l < "$chunk")
                        suspect=$(sed -n "$((done_n + 1))p" "$chunk")
                        # Only promise a list that really exists.
                        if new_file saved "clamav_aborted_$(basename "$chunk")_$(date +%H%M%S)" .list &&
                           cp "$chunk" "$saved" 2>/dev/null; then
                            [ "$EUID" -eq 0 ] && chown "$APP_USER:" "$saved" 2>/dev/null
                            saved="saved to: $saved"
                        else
                            [ -n "$saved" ] && rm -f -- "$saved"
                            saved="could NOT be saved — please scan again: $SCAN_PATH"
                        fi
                        {
                            printf '\nCHUNK ABORTED (%s): %d/%d files done\n' \
                                "$reason" "$done_n" "$total_n"
                            printf 'Stopped at: %s\n' "${suspect:-unknown}"
                            printf 'Full chunk list %s\n' "$saved"
                        } >> "$chunk.out"
                        wrc=2
                    fi
                    echo "$wrc" > "$chunk.rc"
                # All worker payload goes to $chunk.out/.rc/.pid. Whatever else
                # ends up on stdout/stderr is just the shell's own abort
                # messages — those would write right into the progress bar.
                ) >/dev/null 2>&1 &
                active=$(( active + 1 ))
                if [ "$active" -ge "$THREADS" ]; then
                    wait -n
                    active=$(( active - 1 ))
                fi
            done
            wait
        }

        # On each call, reads only the COMPLETE lines that a file has gained
        # since last time. "wc -l" counts newline-terminated lines only — a
        # line that has just been started without its \n is therefore not
        # counted and is automatically deferred to the next round. That
        # removes any need to manage partial line remainders by hand.
        poll_chunk_outputs() {
            local chunk out_file new_total prev line finished
            for chunk in "${CHUNKS[@]}"; do
                # Finished chunks are never touched again — otherwise every
                # poll would cost one wc per chunk, i.e. hundreds of process
                # starts per second towards the end of a large scan.
                [ -n "${DONE_CHUNKS[$chunk]:-}" ] && continue
                out_file="$chunk.out"
                [ -f "$out_file" ] || continue
                # .rc is written only after the last output line. If it
                # exists NOW, the lines read below are the complete output.
                finished=false
                [ -f "$chunk.rc" ] && finished=true
                new_total=$(wc -l < "$out_file" 2>/dev/null) || new_total=0
                prev=${SEEN_LINES[$chunk]:-0}
                if [ "$new_total" -gt "$prev" ]; then
                    while IFS= read -r line; do
                        # 'script' yields CRLF — without stripping it here a
                        # pattern such as '*" FOUND"' no longer matches,
                        # because the line then ends in "FOUND\r".
                        handle_output_line "${line%$'\r'}" "$chunk"
                    done < <(sed -n "$((prev + 1)),${new_total}p" "$out_file")
                    SEEN_LINES[$chunk]=$new_total
                    LAST_GROWTH[$chunk]=$SECONDS   # timestamp of the last progress
                fi
                [ "$finished" = true ] && DONE_CHUNKS[$chunk]=1
            done
        }

        # Terminates chunks that have not written a single new result line for
        # STALL_TIMEOUT seconds. A chunk that moves forward slowly but steadily
        # is therefore never aborted, no matter how long it takes overall.
        check_stalled_chunks() {
            local chunk pid age
            for chunk in "${CHUNKS[@]}"; do
                [ -n "${DONE_CHUNKS[$chunk]:-}" ] && continue
                [ -f "$chunk.pid" ] || continue       # not running (any more)
                [ -f "$chunk.rc"  ] && continue       # already finished
                [ -f "$chunk.stalled" ] && continue   # already aborted
                # Start the clock on first sight, so a chunk that produces no
                # output at all right from the start is detected as well.
                : "${LAST_GROWTH[$chunk]:=$SECONDS}"
                age=$(( SECONDS - LAST_GROWTH[$chunk] ))
                [ "$age" -lt "$STALL_TIMEOUT" ] && continue

                pid=$(cat "$chunk.pid" 2>/dev/null) || continue
                [ -n "$pid" ] || continue
                : > "$chunk.stalled"
                # First the children of 'timeout' (i.e. script/clamdscan),
                # then 'timeout' itself — otherwise the actual scanner
                # survives.
                check_command pkill && pkill -TERM -P "$pid" 2>/dev/null
                kill -TERM "$pid" 2>/dev/null
            done
        }

        monitor_parallel() {
            local run_pid=$1
            declare -A SEEN_LINES LAST_GROWTH DONE_CHUNKS
            while :; do
                poll_chunk_outputs
                check_stalled_chunks
                draw_progress_bar "$scanned" "$total" "$infected"
                kill -0 "$run_pid" 2>/dev/null || break
                sleep 1
            done
            poll_chunk_outputs   # final remainder after the process ended
        }

        run_scanner_parallel &
        RUN_PID=$!
        monitor_parallel "$RUN_PID"
        if ! wait "$RUN_PID" 2>/dev/null; then
            # The dispatcher itself died: stop workers it may have left behind
            note_rc status 2
            kill_workers
        fi
        RUN_PID=""

        # Every chunk must have ended with a status of its own. A missing one
        # means that nobody knows how far that scanner got.
        for chunk in "${CHUNKS[@]}"; do
            v=""
            [ -f "$chunk.rc" ] && v=$(cat "$chunk.rc" 2>/dev/null)
            if [[ "$v" =~ ^[0-9]+$ ]]; then
                note_rc "$chunk" "$v"
            else
                lost_chunks=$(( lost_chunks + 1 ))
            fi
        done
        [ "$lost_chunks" -gt 0 ] && note_rc status 2
        draw_progress_bar "$scanned" "$total" "$infected"
        printf '\n'
    fi

    # --- Second scan for the large files -------------------------------------
    # Always with --alert-exceeds-max, otherwise it would again be unclear whether
    # a file was really checked. Hence without --move and --remove. 10 minutes
    # per file instead of 2 and 100,000 files per archive instead of 10,000:
    # backups are large.
    local before_big=$infected
    if [ "$big_scan" = true ]; then
        echo
        echo "Second scan: $big files above $limit with clamscan (loads the signature database first) ..."
        scan_serially "$BIG_LIST" big --stdout --alert-exceeds-max=yes \
            "--max-filesize=${MAX_FILE_MB}M" "--max-scansize=${MAX_FILE_MB}M" \
            --max-scantime=600000 --max-files=100000
    fi
    printf '%s\n' "$SHOW"

    # --- Summary -------------------------------------------------------------
    local duration result color gap checked gone=${#GONE_PATHS[@]} rc_note=""
    local -a gaps=()
    fmt_duration duration $(( SECONDS - started ))
    checked=$(( scanned - errors - gone - limited ))
    count_lost_files
    gone=$(( gone - LOST_FILES ))

    # "clean" is reserved for scans in which every file found was checked.
    # Everything that speaks against it is listed as a reason. A file that was
    # deleted during the scan does not: it no longer exists.
    [ "${#LIST_ERRORS[@]}" -gt 0 ] &&
        gaps+=( "file list incomplete, errors while collecting: ${#LIST_ERRORS[@]}" )
    [ $(( SKIPPED_FILES + SKIPPED_DIRS )) -gt 0 ] &&
        gaps+=( "not readable, skipped: $SKIPPED_FILES files, $SKIPPED_DIRS directories" )
    [ "$SKIPPED_NAMES" -gt 0 ] &&
        gaps+=( "line break in the name, skipped: $SKIPPED_NAMES files" )
    [ "$lost_chunks" -gt 0 ] &&
        gaps+=( "chunks that ended without a status: $lost_chunks of ${#CHUNKS[@]}" )
    [ "$scanned" -lt "$todo" ] &&
        gaps+=( "files without a result: $(( todo - scanned ))" )
    [ "$errors" -gt 0 ] &&
        gaps+=( "files the scanner could not read: $errors" )
    [ "$problems" -gt 0 ] &&
        gaps+=( "error messages from the scanner: $problems (see log)" )
    [ "$big" -gt 0 ] && [ "$big_scan" = false ] &&
        gaps+=( "above the limit of clamd ($limit), not checked: $big files (see log)" )
    [ "$huge" -gt 0 ] &&
        gaps+=( "above $max_size, too large for ClamAV: $huge files (see log)" )
    [ "$limited" -gt 0 ] &&
        gaps+=( "not checked completely because of a ClamAV limit: $limited files (see log)" )
    [ "$LOST_FILES" -gt 0 ] &&
        gaps+=( "filesystem unmounted during the scan, not checked: $LOST_FILES files" )
    [ "${#GONE_PATHS[@]}" -gt 0 ] && [ ! -e "$SCAN_PATH" ] &&
        gaps+=( "'$SCAN_PATH' no longer exists" )
    if [ "$bad_rc" -ge 2 ] || { [ "$bad_rc" -eq 1 ] && [ $(( infected + limited )) -eq 0 ]; }; then
        gaps+=( "scanner exit code: $bad_rc" )
    elif [ "$rc" -ge 2 ]; then
        rc_note=" (because of the vanished files)"
    fi

    # Detections take priority: a single unreadable file must not hide them.
    if [ "$infected" -gt 0 ]; then
        result="malware found"; color=$RED
        [ "${#gaps[@]}" -gt 0 ] && result+=" (scan incomplete)"
    elif [ $(( checked + limited )) -le 0 ]; then
        result="failed — no file was checked"; color=$RED
    elif [ "${#gaps[@]}" -eq 0 ]; then
        result="clean"; color=$GREEN
    else
        result="incomplete — no detections in the files that were checked"; color=$YELLOW
    fi

    echo "-------------------------------------------"
    echo "Files scanned: $checked of $found"
    echo "Detections:    $infected"
    echo "Read errors:   $errors"
    [ "$gone" -gt 0 ] &&
        echo "Vanished:      $gone (deleted or moved during the scan)"
    echo "Duration:      $duration"
    echo "Result: $color$result$RESET"
    for gap in "${gaps[@]}"; do echo "  - $gap"; done
    echo "Log: $RESULTS_FILE"
    [ -n "$QUARANTINE_DIR" ] && echo "Quarantine: $QUARANTINE_DIR"
    if [ "$acting" = true ] && [ "$infected" -gt "$before_big" ]; then
        echo "${YELLOW}Note:${RESET} detections of the second scan were not moved or deleted: $(( infected - before_big ))"
    fi

    {
        [ "$big_scan" = false ] &&
            sed "s/^/Not checked (above $limit): /" "$BIG_LIST"
        sed "s/^/Not checked (above $max_size): /" "$HUGE_LIST"
        echo "-------------------------------------------"
        echo "Scanned:   $checked of $found"
        echo "Detections: $infected"
        echo "Errors:    $errors"
        echo "Vanished:  $gone"
        echo "Duration:  $duration"
        echo "Exit code: $rc$rc_note"
        echo "Result:    $result"
        for gap in "${gaps[@]}"; do echo "  - $gap"; done
        echo "Finished: $(date)"
    } >> "$RESULTS_FILE" 2>/dev/null || log_ok=false
    [ "$log_ok" = true ] ||
        echo "${YELLOW}Warning:${RESET} the log could not be written completely."

    if [ "$EUID" -ne 0 ] && [ $(( errors + SKIPPED_FILES + SKIPPED_DIRS )) -gt 0 ]; then
        echo
        echo "${YELLOW}Note:${RESET} not everything was readable. Run the script with sudo"
        echo "(or doas) for a complete system scan."
    fi
    return 0
}

# Runs one scan and always cleans up afterwards, whichever way perform_scan
# returns.
run_scan() {
    local rc
    scan_path_allowed || return 1
    perform_scan
    rc=$?
    finish_scan
    return "$rc"
}

# ---------------------------------------------------------------------------
# Main loop
# ---------------------------------------------------------------------------

SCAN_PATH=""
SCAN_START=$SECONDS

while true; do
    show_main_menu
    if ! read -r choice; then
        echo; echo "Bye."
        exit 0
    fi
    case "$choice" in
        1)
            if [ "$EUID" -ne 0 ]; then
                echo "${YELLOW}A system scan without root cannot read most files.${RESET}"
                ask_yes_no "Continue anyway?" n || continue
            fi
            SCAN_PATH="/"
            run_scan
            ;;
        2) select_external_drive && run_scan ;;
        3) select_custom_path   && run_scan ;;
        4) echo "Bye."; exit 0 ;;
        *) echo "Invalid input. Please choose 1–4." ;;
    esac
done

#!/bin/bash
# Run as the intended GUI account. Only installation of the system job needs sudo.
set -eu
umask 077
export PATH=/usr/bin:/bin:/usr/sbin:/sbin
test "$(uname)" = Darwin && test "$(id -u)" != 0 || {
    echo 'Run as the intended non-root macOS console user.' >&2
    exit 1
}
broker=net.talkincode.subtty.desktop-broker
helper=net.talkincode.subtty.desktop-aqua
gui="gui/$(id -u)"
daemon="/Library/LaunchDaemons/$broker.plist"
agent="$HOME/Library/LaunchAgents/$helper.plist"

stage() {
    local bin="$1" cfg="$2" dir="$3" job plist
    [[ "$bin" = /* && -f "$bin" && -x "$bin" && "$cfg" = /* && -f "$cfg" && ! -L "$cfg" ]] || {
        echo 'Use absolute executable and configuration paths.' >&2
        exit 1
    }
    [[ "$(stat -f %u "$cfg")" = "$(id -u)" && "$(stat -f %Lp "$cfg")" =~ ^[46]00$ ]] || {
        echo 'Use a private configuration file owned by the console user.' >&2
        exit 1
    }
    local runtime="$(dirname "$cfg")/.subtty-aqua"
    [[ ${#runtime} -lt 90 ]] || { echo 'Use a shorter configuration path.' >&2; exit 1; }
    for job in "$broker" "$helper"; do
        plist="$dir/$job.plist"
        plutil -create xml1 "$plist"
        plutil -insert Label -string "$job" "$plist"
        plutil -insert RunAtLoad -bool YES "$plist"
        plutil -insert KeepAlive -bool YES "$plist"
        plutil -insert ProgramArguments -array "$plist"
        plutil -insert ProgramArguments.0 -string "$bin" "$plist"
        if [[ "$job" = "$broker" ]]; then
            plutil -insert UserName -string "$(id -un)" "$plist"
            plutil -insert ProgramArguments.1 -string mac-broker "$plist"
        else
            plutil -insert LimitLoadToSessionType -string Aqua "$plist"
            plutil -insert ProgramArguments.1 -string mac-helper "$plist"
        fi
        plutil -insert ProgramArguments.2 -string "$runtime" "$plist"
        if [[ "$job" = "$broker" ]]; then
            plutil -insert ProgramArguments.3 -string "$cfg" "$plist"
        fi
        plutil -insert StandardErrorPath -string "$HOME/Library/Logs/$job.log" "$plist"
        plutil -lint "$plist"
    done
}

case "${1:-}" in
    stage)
        mkdir "$4"
        stage "$2" "$3" "$4"
        ;;
    install)
        [[ ! -e "$daemon" && ! -e "$agent" ]] || { echo 'Existing split jobs found.' >&2; exit 1; }
        dir="$(mktemp -d)"
        trap '/bin/rm -rf "$dir"' EXIT
        stage "$2" "$3" "$dir"
        mkdir -p "$HOME/Library/LaunchAgents" "$HOME/Library/Logs"
        sudo /usr/bin/install -m 644 -o root -g wheel "$dir/$broker.plist" "$daemon"
        rollback() {
            launchctl bootout "$gui/$helper" 2>/dev/null || true
            sudo /bin/launchctl bootout "system/$broker" 2>/dev/null || true
            /bin/rm -f "$agent"
            sudo /bin/rm -f "$daemon"
        }
        trap rollback ERR
        /usr/bin/install -m 600 "$dir/$helper.plist" "$agent"
        launchctl bootstrap "$gui" "$agent"
        sudo /bin/launchctl bootstrap system "$daemon"
        trap - ERR
        ;;
    status)
        for job in "system/$broker" "$gui/$helper"; do
            echo "$job"
            launchctl print "$job" 2>/dev/null | grep -E '^[[:space:]]*(state|pid|last exit code) =' || echo 'Not loaded'
        done
        ;;
    remove)
        if launchctl print "system/$broker" >/dev/null 2>&1; then
            sudo /bin/launchctl bootout "system/$broker"
        fi
        if launchctl print "$gui/$helper" >/dev/null 2>&1; then
            launchctl bootout "$gui/$helper"
        fi
        sudo /bin/rm -f "$daemon"
        /bin/rm -f "$agent"
        ;;
    *)
        echo "Usage: $0 stage BIN CONFIG NEW_DIR | install BIN CONFIG | status | remove" >&2
        exit 2
        ;;
esac

#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 fail2zig maintainers
# Does:  Bans TARGET distinct subjects through a real daemon on nftables, then stops it, leaving the state and config notify restarts from.
# Holds: It exits 65 unless its network namespace differs from the parent one the runner recorded.

set -euo pipefail
umask 077
[[ $# == 3 ]] || { echo 'usage: populate.sh BIN WORK ORACLE' >&2; exit 64; }
BIN=$1 W=$2 ORACLE=$3
HERE=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
CHECK="$HERE/populate_check.py"
[[ $BIN == /* && $W == /* && $ORACLE == /* && -x $BIN && -x $ORACLE && -d $W ]] || exit 64
# Why: The work path is written into TOML strings unescaped, so a path holding a quote, backslash or newline is refused.
case "$W" in *'"'*|*'\'*|*$'\n'*|*$'\r'*) exit 64;; esac
TARGET=${TARGET:-400}; READY_SECONDS=${READY_SECONDS:-60}
[[ $TARGET =~ ^[0-9]+$ && $READY_SECONDS =~ ^[0-9]+$ ]] || exit 64
(( TARGET > 0 && TARGET <= 64000 && READY_SECONDS > 0 && READY_SECONDS <= 600 )) || exit 64
# Why: The script programs the firewall, so it refuses to run in the network namespace the runner recorded as its parent.
[[ -n ${F2Z_NATIVE_PARENT_NETNS:-} && $(readlink /proc/self/ns/net) != "$F2Z_NATIVE_PARENT_NETNS" ]] || {
    echo 'distinct runner-owned network namespace required' >&2
    exit 65
}
S=$(mktemp -d /tmp/f2z-populate.XXXXXXXX)
D=; LOG="$W/portsentry.log"; OTHER="$W/other.log"
DB="$W/state/fail2zig.sqlite"
fail() { echo "populate: $*" >&2; exit 1; }
alive() { [[ -n $D ]] && kill -0 "$D" 2>/dev/null; }
cleanup() {
    local rc=$?
    trap - EXIT INT TERM
    if alive; then
        kill -TERM "$D" 2>/dev/null || :
        for ((i=0;i<100;i++)); do alive || break; sleep .1; done
        if alive; then kill -KILL "$D" 2>/dev/null || :; fi
    fi
    if [[ -n $D ]]; then wait "$D" 2>/dev/null || :; fi
    rm -rf -- "$S"
    exit "$rc"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
check() { python3 -B "$CHECK" "$@"; }
config() {
cat > "$W/config-populate.toml" <<EOF
[global]
native_ingestion = true
log_level = "info"
log_target = "$W/daemon-populate.log"
socket_path = "$S/f.sock"
state_file = "$DB"
metrics_enabled = false
firewall = "nftables"
[defaults]
enforce = true
maxretry = 5
findtime = 600
bantime = 3600
[jails.sshd]
enabled = true
filter = "sshd"
source = "file"
timestamp = "undated"
logpath = ["$OTHER"]
[jails.portsentry]
enabled = true
filter = "portsentry"
source = "file"
timestamp = "iso8601"
logpath = ["$LOG"]
maxretry = 1
EOF
}
ready() {
    local end=$((SECONDS+READY_SECONDS))
    while (( SECONDS < end )); do
        alive || fail 'daemon exited before READY'
        if grep -q 'native: ready' "$W/daemon-populate.log"; then return; fi
        sleep .1
    done
    fail 'READY deadline exceeded'
}
stop() {
    alive || fail 'daemon exited unexpectedly'
    kill -TERM "$D"
    local end=$((SECONDS+30))
    while alive && (( SECONDS < end )); do sleep .1; done
    alive && fail 'daemon ignored TERM for 30 seconds'
    local rc=0; wait "$D" || rc=$?; D=
    (( rc == 0 )) || fail "daemon exit=$rc"
}
elems() {
    local count=$1 end=$((SECONDS+READY_SECONDS))
    while (( SECONDS < end )); do
        alive || fail 'daemon exited waiting for elements'
        timeout 10 "$ORACLE" > "$W/kernel-current.txt"
        if check count "$W/kernel-current.txt" "$count" quiet; then return; fi
        sleep .2
    done
    fail "kernel element count did not reach $count"
}
line() {
    printf '%s Scan from: [%s] (%s) protocol: [TCP] port: [23] type: [Connect] IP opts: [unknown] ignored: [false] triggered: [true] noblock: [true] blocked: [false]\n' \
        "$(date -u +%Y-%m-%dT%H:%M:%S.%3N+0000)" "$1" "$1" >> "$LOG"
}
ip link set lo up
[[ -z $(find "$W" -mindepth 1 -maxdepth 1 -print -quit) ]] || fail 'WORK must be empty'
mkdir "$W/state"; : > "$LOG"; : > "$OTHER"
config
: > "$W/daemon-populate.log"
"$BIN" --config "$W/config-populate.toml" >> "$W/stdout-populate.log" 2>&1 & D=$!
ready
for ((n=0;n<TARGET;n++)); do line "198.18.$((n/250)).$((n%250+1))"; sleep .25; done
elems "$TARGET"
timeout 8 "$BIN" --socket "$S/f.sock" --timeout 5000 --output json status > "$W/status-populate.json"
check status "$W/status-populate.json"
stop
printf '%s\n' "$TARGET" > "$W/target-count"
echo "populate: PASS $TARGET subjects"

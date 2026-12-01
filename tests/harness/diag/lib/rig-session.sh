#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 fail2zig maintainers
# Does:  Starts the daemon under a generated config in the rig namespace, runs one check against it and collects status evidence.
# Holds: The daemon and the check run inside the caller's network namespace, where only loopback exists.

set -euo pipefail
umask 077
BIN="$1"; WORK="$2"; SOCKDIR="$3"; SCENARIO="$4"; CHECK="$5"; SECS="$6"; NLMON="$7"; RUN="$8"
HARNESS=$(cd "$(dirname "$0")/.." && pwd)
export PATH="$PATH:/usr/sbin:/sbin"
SOCK="$SOCKDIR/f.sock"; LOG="$WORK/portsentry.log"; OTHER="$WORK/other.log"
mkdir -p "$WORK/state" "$WORK/diag" "$RUN/check"
: > "$LOG"; : > "$OTHER"
if [ "$SCENARIO" != empty ]; then
  cp -p "$SCENARIO"/fail2zig.sqlite* "$WORK/state/" || { echo "rig: no fail2zig.sqlite in $SCENARIO" | tee "$RUN/check/result.txt"; exit 2; }
fi
cat > "$WORK/config.toml" <<EOF
[global]
native_ingestion = true
log_level = "info"
log_target = "$WORK/daemon.log"
socket_path = "$SOCK"
state_file = "$WORK/state/fail2zig.sqlite"
metrics_enabled = true
metrics_bind = "127.0.0.1"
metrics_port = 9108
firewall = "nftables"
[defaults]
enforce = true
maxretry = 5
findtime = 600
bantime = 600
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
ip link set lo up
diag=0; "$BIN" --version | grep -q '+diag' && diag=1
DPID=""; CHECK_PID=""
cleanup() {
  local rc=$? daemon_rc=0
  trap - EXIT INT TERM
  if [ -n "$CHECK_PID" ] && kill -0 "$CHECK_PID" 2>/dev/null; then
    kill -TERM -- "-$CHECK_PID" 2>/dev/null || true
    sleep 1
    kill -KILL -- "-$CHECK_PID" 2>/dev/null || true
    wait "$CHECK_PID" 2>/dev/null || true
  fi
  if [ -n "$DPID" ]; then
    kill -TERM "$DPID" 2>/dev/null || true
    local deadline=$((SECONDS + 30))
    while kill -0 "$DPID" 2>/dev/null && [ "$SECONDS" -lt "$deadline" ]; do sleep 0.1; done
    if kill -0 "$DPID" 2>/dev/null; then
      echo "rig: daemon required forced shutdown" >&2
      kill -KILL -- "-$DPID" 2>/dev/null || true
      rc=1
    fi
    wait "$DPID" || daemon_rc=$?
    [ "$daemon_rc" -eq 0 ] || rc=1
  fi
  for name in daemon.log daemon.stdout; do
    if [ -f "$WORK/$name" ]; then cp "$WORK/$name" "$RUN/" || rc=1; fi
  done
  if [ "$diag" = 1 ] && [ -f "$WORK/diag/fail2zig-diag.jsonl" ]; then
    cp "$WORK/diag/fail2zig-diag.jsonl" "$RUN/" || rc=1
  fi
  exit "$rc"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
if [ "$diag" = 1 ]; then export FAIL2ZIG_DIAG_DIR="$WORK/diag"; fi
cp "$WORK/config.toml" "$RUN/config.toml"
uname -a > "$RUN/host.txt"
sha256sum "$BIN" > "$RUN/binary.sha256"
if [ -f "$WORK/state/fail2zig.sqlite" ]; then sha256sum "$WORK/state/"* > "$RUN/state-before.sha256"; fi
STARTED_AT=$EPOCHREALTIME
setsid "$BIN" --config "$WORK/config.toml" > "$WORK/daemon.stdout" 2>&1 &
DPID=$!
deadline=$((SECONDS + 30))
ready=0
while [ "$SECONDS" -lt "$deadline" ]; do
  kill -0 "$DPID" 2>/dev/null || break
  if [ -S "$SOCK" ] && "$BIN" --socket "$SOCK" --timeout 500 --output json status > "$RUN/status-before.json" 2>/dev/null \
      && python3 -I "$HARNESS/lib/evidence.py" ready < "$RUN/status-before.json"; then
    ready=1
    break
  fi
  sleep 0.1
done
READY_AT=$EPOCHREALTIME
if [ "$ready" != 1 ]; then
  reason="daemon did not become ready within 30 s"
  kill -0 "$DPID" 2>/dev/null || reason="daemon exited during startup"
  echo "fail: $reason" | tee "$RUN/check/result.txt"
  exit 2
fi
echo "rig: ready after $(awk -v a="$STARTED_AT" -v b="$READY_AT" 'BEGIN{printf "%.2f", b-a}') s, diag=$diag"
if [ "$diag" = 1 ]; then "$BIN" --socket "$SOCK" --timeout 5000 --output json diag clock show > "$RUN/clock-before.json"; fi
F2Z_MODE=rig F2Z_SCENARIO="$SCENARIO" F2Z_SECONDS="$SECS" F2Z_NLMON="$NLMON" F2Z_BIN="$BIN" F2Z_SOCK="$SOCK" \
F2Z_CONFIG="$WORK/config.toml" F2Z_UNIT="" F2Z_PID="$DPID" F2Z_NS_EXEC="" F2Z_OUT="$RUN/check" F2Z_HARNESS="$HARNESS" \
F2Z_PORTSENTRY_LOG="$LOG" F2Z_STARTED_AT="$STARTED_AT" F2Z_READY_AT="$READY_AT" F2Z_DIAG_DIR="$WORK/diag" \
  setsid timeout --kill-after=5s $((SECS + 120)) "$HARNESS/checks/$CHECK" > "$RUN/check.console" 2>&1 &
CHECK_PID=$!
check_rc=0
wait "$CHECK_PID" || check_rc=$?
CHECK_PID=""
echo "rig: check exit $check_rc"
collection_rc=0
"$BIN" --socket "$SOCK" --timeout 5000 --output json status > "$RUN/status.json" 2>&1 || collection_rc=1
"$BIN" --socket "$SOCK" --timeout 5000 --output json jails > "$RUN/jails.json" 2>&1 || collection_rc=1
if [ "$diag" = 1 ]; then
  "$BIN" --socket "$SOCK" --timeout 5000 --output json diag clock show > "$RUN/clock.json" 2>&1 || collection_rc=1
fi
python3 -I -c 'import sys, urllib.request; sys.stdout.write(urllib.request.urlopen("http://127.0.0.1:9108/metrics", timeout=5).read().decode())' > "$RUN/metrics.txt" 2>&1 || collection_rc=1
bundle_rc=0
"$BIN" support-bundle --config "$WORK/config.toml" --socket "$SOCK" --out - > "$RUN/support-bundle.json" 2> "$RUN/support-bundle.err" || bundle_rc=$?
echo "exit $bundle_rc" >> "$RUN/support-bundle.err"
[ "$check_rc" -eq 0 ] || exit "$check_rc"
exit "$collection_rc"

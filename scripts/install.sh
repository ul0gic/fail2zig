#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 fail2zig maintainers
# Does:  Installs a verified fail2zig release or a local build as a systemd service, without starting it.
# Holds: Nothing outside root-controlled staging changes until downloads verify, no process holds the state or runs as the host account.

set -euo pipefail


REPO="${FAIL2ZIG_REPO:-ul0gic/fail2zig}"
VERSION="${FAIL2ZIG_VERSION:-latest}"
PREFIX="${FAIL2ZIG_PREFIX:-/usr/local}"
CONFIG_DIR="${FAIL2ZIG_CONFIG_DIR:-/etc/fail2zig}"
SYSTEMD_DIR="${FAIL2ZIG_SYSTEMD_DIR:-/etc/systemd/system}"
SYSTEM_GROUP="${FAIL2ZIG_GROUP:-fail2zig}"
SYSTEM_USER=fail2zig
STATE_DIR=/var/lib/fail2zig
STATE_FILE=${STATE_DIR}/state.bin
MAN_DIR="${FAIL2ZIG_MAN_DIR:-${PREFIX}/share/man}"
DOC_DIR="${FAIL2ZIG_DOC_DIR:-${PREFIX}/share/doc/fail2zig}"

DRY_RUN=0
LOCAL_BIN=""
SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]:-$0}")" && pwd)"
REPO_ROOT="$(cd -- "${SCRIPT_DIR}/.." && pwd)"

TMPDIR_BASE="${TMPDIR:-/tmp}"
WORKDIR=""


log()  { printf 'fail2zig: %s\n' "$*" >&2; }
die()  { printf 'fail2zig: error: %s\n' "$*" >&2; exit 1; }
run()  {
  if [ "${DRY_RUN}" -eq 1 ]; then
    printf 'fail2zig: DRY-RUN: %s\n' "$*" >&2
  else
    "$@"
  fi
}

cleanup() {
  if [ -n "${WORKDIR}" ] && [ -d "${WORKDIR}" ]; then
    rm -rf "${WORKDIR}"
  fi
}
trap cleanup EXIT

usage() {
  cat <<'USAGE'
Usage: install.sh [OPTIONS]

Options:
  --dry-run               Print each install change instead of making it.
                          A dry run still downloads and verifies the release
                          into a new staging directory under $TMPDIR (default
                          /tmp), removed on exit.
                          When <config-dir>/config.toml exists, it runs the
                          staged executable once with --test-config to read
                          the configured state file and socket paths.
  --local-bin <dir>       Install from a local directory containing a freshly
                          built `fail2zig` executable instead of downloading
                          a release.
  --version <tag>         Version tag to install (default: latest), in the
                          form vMAJOR.MINOR.PATCH; a leading v may be left out.
                          Equivalent to FAIL2ZIG_VERSION=<tag>.

Each download has a time and size bound, and SHA256SUMS must list each
file exactly once; the installer stops before changing anything when a
bound is exceeded or the manifest entry is missing or repeated.
  -h, --help              Show this help.

Environment overrides:
  FAIL2ZIG_VERSION        Release tag, e.g. v0.4.9 (default: latest).
  FAIL2ZIG_REPO           GitHub owner/repo (default: ul0gic/fail2zig).
  FAIL2ZIG_PREFIX         Install prefix (default: /usr/local).
  FAIL2ZIG_CONFIG_DIR     Config directory (default: /etc/fail2zig).
  FAIL2ZIG_SYSTEMD_DIR    systemd unit directory (default: /etc/systemd/system).
  FAIL2ZIG_GROUP          System group name (default: fail2zig).
  FAIL2ZIG_MAN_DIR        Man-page root (default: <prefix>/share/man).
  FAIL2ZIG_DOC_DIR        Notice directory (default: <prefix>/share/doc/fail2zig).
USAGE
}


while [ $# -gt 0 ]; do
  case "$1" in
    --dry-run)     DRY_RUN=1; shift ;;
    --local-bin)   [ $# -ge 2 ] || die "--local-bin requires an argument"
                   LOCAL_BIN="$2"; shift 2 ;;
    --version)     [ $# -ge 2 ] || die "--version requires an argument"
                   VERSION="$2"; shift 2 ;;
    -h|--help)     usage; exit 0 ;;
    *)             usage; die "unknown argument: $1" ;;
  esac
done


require_cmd() {
  command -v "$1" >/dev/null 2>&1 || die "missing required command: $1"
}

require_cmd uname
require_cmd install
require_cmd mktemp
require_cmd sha256sum

if [ -z "${LOCAL_BIN}" ]; then
  require_cmd curl
fi

if [ "${DRY_RUN}" -ne 1 ]; then
  if [ "${EUID:-$(id -u)}" -ne 0 ]; then
    die "must run as root (try: sudo $0 $*)"
  fi
fi


detect_target() {
  local arch
  arch="$(uname -m)"
  case "${arch}" in
    x86_64|amd64) echo "x86_64-linux-musl" ;;
    aarch64|arm64) echo "aarch64-linux-musl" ;;
    *)
      die "unsupported architecture: ${arch}. fail2zig is built for x86_64 and aarch64 only; nothing was installed"
      ;;
  esac
}

TARGET="$(detect_target)"
log "detected target: ${TARGET}"


MiB=1048576
# Why: The largest v0.4.12 release executable is 8,341,256 bytes, so 32 MiB leaves about four times that.
EXECUTABLE_MAX_BYTES=$((32 * MiB))
# Why: The largest v0.4.12 text asset is fail2zig.1 at 57,600 bytes and the latest-release API response about 58 KB.
TEXT_MAX_BYTES=$((1 * MiB))
# Why: The v0.4.12 x86_64 staged files total 8,475,267 bytes; the executable bound plus 1 MiB for all text files caps the sum.
STAGE_MAX_BYTES=$((EXECUTABLE_MAX_BYTES + MiB))
# Why: At 300 seconds the 8.3 MB executable needs about 28 KB/s; curl(1) restarts --max-time on each of the four attempts.
EXECUTABLE_MAX_SECONDS=300
# Why: At 60 seconds a text asset of 1 MiB needs about 17 KB/s; v0.4.12 text assets are under 58 KB.
TEXT_MAX_SECONDS=60

# Does:  Downloads one URL to a file within a byte limit and a per-attempt time limit, or stops the install naming the bound.
download() {
  local url="$1" dest="$2" name="$3" limit="$4" seconds="$5" bound="$6" rc=0 size
  curl -fsSL --retry 3 --max-time "${seconds}" --max-filesize "${limit}" -o "${dest}" "${url}" || rc=$?
  # Why: curl(1) exits 28 when --max-time expires and 63 when --max-filesize is exceeded.
  case "${rc}" in
    0) ;;
    28) die "download of ${name} timed out at its ${seconds}-second per-attempt time bound; nothing was installed" ;;
    63) die "${name} exceeds ${bound}; nothing was installed" ;;
    *) die "download of ${name} failed (curl exit ${rc}); nothing was installed" ;;
  esac
  # Why: Before curl 8.4.0, --max-filesize has no effect when the server does not announce the size (curl(1)).
  size="$(wc -c < "${dest}")"
  [ "${size}" -le "${limit}" ] || die "${name} exceeds ${bound}; nothing was installed"
}

# Does:  Prints the release tag to install, resolving "latest" through the GitHub API and adding a missing leading v.
resolve_version() {
  local v="$1"
  if [ "${v}" = "latest" ]; then
    log "resolving latest release from github.com/${REPO}..."
    local api="https://api.github.com/repos/${REPO}/releases/latest"
    local tag
    download "${api}" "${WORKDIR}/latest-release.json" "the latest release metadata" \
      "${TEXT_MAX_BYTES}" "${TEXT_MAX_SECONDS}" "its ${TEXT_MAX_BYTES}-byte size bound"
    tag="$(sed -n 's/.*"tag_name": *"\([^"]*\)".*/\1/p' "${WORKDIR}/latest-release.json" | head -n1)"
    [ -n "${tag}" ] || die "could not resolve latest release tag (GitHub API returned no tag_name)"
    echo "${tag}"
  else
    case "${v}" in
      v*) echo "${v}" ;;
      *)  echo "v${v}" ;;
    esac
  fi
}

# Does:  Stops the install unless the tag has the vMAJOR.MINOR.PATCH form every fail2zig release is published under.
check_release_tag() {
  local shown
  [[ "$1" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] && return
  printf -v shown '%q' "$1"
  die "release tag must have the form vMAJOR.MINOR.PATCH (got: ${shown}); nothing was installed"
}


check_staging_parent() {
  local parts=() paths=(/) acc="" part dir owner mode
  local fix="unset TMPDIR or point it at a root-owned directory"
  [[ "$TMPDIR_BASE" == /* ]] || die "staging directory must be an absolute path: ${TMPDIR_BASE}; ${fix}"
  IFS=/ read -ra parts <<< "${TMPDIR_BASE#/}"
  for part in "${parts[@]}"; do
    [ -n "$part" ] || continue
    acc="$acc/$part"; paths+=("$acc")
  done
  # Why: Another user who can rename any directory on this path could swap the verified files before root installs them.
  for dir in "${paths[@]}"; do
    [ ! -L "$dir" ] || die "staging path is a symbolic link: ${dir}; ${fix}"
    [ -d "$dir" ] || die "staging path is not a directory: ${dir}; ${fix}"
    # Why: stat(1) reports the named directory itself without -L, and %a includes the sticky bit as 01000.
    read -r owner mode < <(stat -c '%u %a' "$dir")
    [ "$owner" = 0 ] || die "staging directory is not owned by root: ${dir}; ${fix}"
    (( (8#$mode & 0022) == 0 || (8#$mode & 01000) != 0 )) ||
      die "staging directory is writable by other users without the sticky bit: ${dir}; ${fix}"
  done
}

# Why: Only a root run executes and installs from staging, so a non-root dry run keeps the user's own TMPDIR.
if [ "${EUID:-$(id -u)}" -eq 0 ]; then
  require_cmd stat
  check_staging_parent
fi
WORKDIR="$(mktemp -d "${TMPDIR_BASE}/fail2zig-install.XXXXXX")"
log "staging in ${WORKDIR}"

RESOLVED_TAG=""
if [ -z "${LOCAL_BIN}" ]; then
  RESOLVED_TAG="$(resolve_version "${VERSION}")"
  check_release_tag "${RESOLVED_TAG}"
  log "using release: ${RESOLVED_TAG}"
fi


stage_from_release() {
  local tag="$1"
  local base="https://github.com/${REPO}/releases/download/${tag}"
  local version="${tag#v}"

  local daemon_asset="fail2zig-v${version}-${TARGET}"
  local asset limit seconds bound staged=0

  for asset in \
    SHA256SUMS \
    "${daemon_asset}" \
    fail2zig.service \
    fail2zig.toml.example \
    fail2zig.1 \
    fail2zig.toml.5 \
    LICENSE \
    SQLITE-NOTICE.md
  do
    limit="${TEXT_MAX_BYTES}"
    seconds="${TEXT_MAX_SECONDS}"
    if [ "${asset}" = "${daemon_asset}" ]; then
      limit="${EXECUTABLE_MAX_BYTES}"
      seconds="${EXECUTABLE_MAX_SECONDS}"
    fi
    bound="its ${limit}-byte size bound"
    # Why: The file's own limit shrinks to what the staging bound has left, so curl stops the transfer that would cross it.
    if [ $((STAGE_MAX_BYTES - staged)) -lt "${limit}" ]; then
      limit=$((STAGE_MAX_BYTES - staged))
      bound="the ${STAGE_MAX_BYTES}-byte bound on all staged release files"
      # Why: curl(1) treats --max-filesize 0 as no limit.
      [ "${limit}" -gt 0 ] || die "${asset} exceeds ${bound}; nothing was installed"
    fi
    log "downloading ${asset}"
    download "${base}/${asset}" "${WORKDIR}/${asset}" "${asset}" "${limit}" "${seconds}" "${bound}"
    staged=$((staged + $(wc -c < "${WORKDIR}/${asset}")))
    [ "${asset}" = SHA256SUMS ] || verify_sha "${asset}"
  done

  echo "${daemon_asset}" > "${WORKDIR}/.daemon_name"
}

# Does:  Checks a staged asset against the one SHA256SUMS line naming it exactly, with or without a leading ./.
verify_sha() {
  local asset="$1"
  local expected count
  # Why: The name is compared as a literal string, so regular-expression characters in it match only themselves.
  expected="$(ASSET="${asset}" awk '
    BEGIN { name = ENVIRON["ASSET"] }
    {
      digest = substr($0, 1, 64); rest = substr($0, 65)
      if (digest ~ /^[0-9a-f]+$/ && length(digest) == 64 && (rest == "  " name || rest == "  ./" name)) print digest
    }' "${WORKDIR}/SHA256SUMS")"
  count="$(printf '%s' "${expected}" | grep -c '^' || :)"
  [ "${count}" -ne 0 ] || die "no SHA256SUMS entry for ${asset}; nothing was installed"
  [ "${count}" -eq 1 ] || die "SHA256SUMS lists ${asset} ${count} times; refusing an ambiguous manifest; nothing was installed"

  local actual
  actual="$(sha256sum "${WORKDIR}/${asset}" | awk '{print $1}')"
  if [ "${expected}" != "${actual}" ]; then
    die "SHA256 mismatch for ${asset}: expected=${expected} actual=${actual}"
  fi
  log "verified SHA256: ${asset}"
}

stage_from_local() {
  local dir="$1"
  [ -d "${dir}" ] || die "--local-bin directory does not exist: ${dir}"
  [ -x "${dir}/fail2zig" ] || die "missing executable: ${dir}/fail2zig"

  cp "${dir}/fail2zig" "${WORKDIR}/fail2zig"
  echo "fail2zig" > "${WORKDIR}/.daemon_name"

  local source_path
  local staged_name
  for source_path in \
    deploy/fail2zig.service \
    deploy/fail2zig.toml.example \
    docs/man/fail2zig.1 \
    docs/man/fail2zig.toml.5 \
    LICENSE \
    SQLITE-NOTICE.md
  do
    [ -f "${REPO_ROOT}/${source_path}" ] || die "missing ${source_path} in repo tree"
    staged_name="${source_path##*/}"
    cp "${REPO_ROOT}/${source_path}" "${WORKDIR}/${staged_name}"
  done

  log "staged executable from ${dir}"
}

if [ -n "${LOCAL_BIN}" ]; then
  stage_from_local "${LOCAL_BIN}"
else
  stage_from_release "${RESOLVED_TAG}"
fi

DAEMON_STAGED="${WORKDIR}/$(cat "${WORKDIR}/.daemon_name")"


[[ "$SYSTEM_GROUP" =~ ^[a-z_][a-z0-9_-]*$ ]] || die "invalid system group name"
for path in "$PREFIX" "$CONFIG_DIR" "$SYSTEMD_DIR" "$MAN_DIR" "$DOC_DIR"; do
  [[ "$path" =~ ^/[a-zA-Z0-9_./-]+$ ]] || die "install paths must be absolute and contain only letters, digits, /, _, . or -"
done
for cmd in getent stat readlink od awk; do require_cmd "$cmd"; done

check_stopped() {
  local proc fd target state_path installed="${PREFIX}/bin/fail2zig"
  local account_proc key uid_real uid_eff uid_saved uid_fs proc_mnt self_mnt
  self_mnt="$(stat -L -c '%d:%i' "/proc/$$/ns/mnt" 2>/dev/null || :)"
  # Why: sd_booted(3) defines /run/systemd/system as the test that systemd is PID 1; systemctl(1) is-active exits 0 only for an active unit.
  if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ] && systemctl is-active --quiet fail2zig.service; then
    die "fail2zig.service is active; stop it before installing (systemctl stop fail2zig.service)"
  fi
  for proc in /proc/[0-9]*; do
    [ -d "$proc" ] || continue
    [ "${proc##*/}" != "$$" ] || continue
    # Why: proc(5) exe is the inode the process runs, so a binary replaced since exec is left to the state-holder checks below.
    if [ -e "$installed" ] && [[ "$proc/exe" -ef "$installed" ]]; then
      die "PID ${proc##*/} is running ${installed}; stop it before installing"
    fi
    for fd in "$proc"/fd/*; do
      for state_path in "$STATE_FILE" "$STATE_FILE-wal" "$STATE_FILE-shm"; do
        if [ -e "$state_path" ] && [[ "$fd" -ef "$state_path" ]]; then
          die "state inode is open by PID ${proc##*/}; stop every writer before installing"
        fi
      done
      target="$(readlink "$fd" 2>/dev/null || :)"
      case "$target" in
        "$STATE_FILE"|"$STATE_FILE-wal"|"$STATE_FILE-shm")
          die "state is open by PID ${proc##*/}; stop every writer before installing" ;;
      esac
    done
    if [ -n "$SERVICE_UID" ] && [ "$SERVICE_UID" != 0 ]; then
      account_proc=""
      # Why: proc(5) gives the real, effective, saved and filesystem uids on the Uid line, and a vanished process has no status.
      while read -r key uid_real uid_eff uid_saved uid_fs _; do
        [ "$key" = Uid: ] || continue
        case " $uid_real $uid_eff $uid_saved $uid_fs " in *" $SERVICE_UID "*) account_proc=1 ;; esac
        break
      done 2>/dev/null < "$proc/status" || :
      if [ -n "$account_proc" ]; then
        # Why: namespaces(7) gives processes in one mount namespace the same device and inode on their ns/mnt links.
        proc_mnt="$(stat -L -c '%d:%i' "$proc/ns/mnt" 2>/dev/null || :)"
        if [ -n "$self_mnt" ] && [ -n "$proc_mnt" ] && [ "$proc_mnt" != "$self_mnt" ]; then
          account_proc=""
        fi
      fi
      [ -z "$account_proc" ] || die "PID ${proc##*/} runs as ${SYSTEM_USER}; stop every process of that account before installing"
    fi
  done
}

# Why: chmod(1) follows symbolic links, so a link planted where another account writes would redirect root's change.
require_regular_target() {
  [ ! -L "$1" ] || die "refusing symlink before changing ownership or mode: $1"
  [ ! -e "$1" ] || [ -f "$1" ] || die "refusing non-regular file before changing ownership or mode: $1"
}

check_state() {
  local path owner mode
  local ancestors=() acc="" part
  local IFS=/
  for part in ${STATE_DIR#/}; do acc="$acc/$part"; ancestors+=("$acc"); done
  unset IFS
  for path in "${ancestors[@]}"; do
    [ ! -L "$path" ] || die "refusing symlink state parent: $path"
    [ -e "$path" ] || continue
    [ -d "$path" ] || die "state parent is not a directory: $path"
    owner="$(stat -c %u "$path")"
    if [ "$path" = "$STATE_DIR" ]; then
      [ "$owner" = 0 ] || [ "$owner" = "$SERVICE_UID" ] || die "unexpected state directory owner: $path"
    else
      [ "$owner" = 0 ] || die "state ancestor must be root-owned: $path"
    fi
    mode="$(stat -c %a "$path")"
    (( (8#$mode & 0022) == 0 )) || die "state parent is group/world writable: $path"
  done
  for path in "$STATE_FILE" "$STATE_FILE-wal" "$STATE_FILE-shm"; do
    [ ! -L "$path" ] || die "refusing symlink state file: $path"
    [ -e "$path" ] || continue
    [ -f "$path" ] && [ "$(stat -c %h "$path")" = 1 ] || die "state must be a regular file with one link: $path"
    owner="$(stat -c %u "$path")"
    [ "$owner" = 0 ] || [ "$owner" = "$SERVICE_UID" ] || die "unexpected state file owner: $path"
  done
  if [ -f "$STATE_FILE" ]; then
    # Why: Every SQLite database begins with the 16 bytes "SQLite format 3" and a NUL (sqlite.org/fileformat.html).
    [ "$(od -An -tx1 -N16 "$STATE_FILE" | tr -d ' \n')" = 53514c69746520666f726d6174203300 ] ||
      die "state.bin is not native SQLite; legacy v0.3.0 state cannot be converted by this installer. Preserve it and select a new native database explicitly."
  elif [ -e "$STATE_FILE-wal" ] || [ -e "$STATE_FILE-shm" ]; then
    die "orphan SQLite sidecar; restore the complete database before installing"
  fi
}

SERVICE_UID="$(id -u "$SYSTEM_USER" 2>/dev/null || :)"
SOCKET_PATH=/run/fail2zig/fail2zig.sock
if [ -f "$CONFIG_DIR/config.toml" ]; then
  [ ! -L "$CONFIG_DIR/config.toml" ] || die "refusing symlink configuration"
  # Why: curl creates the verified release file without execute permission, and dry-run also runs this check.
  chmod 0700 "$DAEMON_STAGED"
  log "running the staged executable with --test-config to read state and socket paths from ${CONFIG_DIR}/config.toml"
  effective="$("$DAEMON_STAGED" --config "$CONFIG_DIR/config.toml" --test-config)" ||
    die "staged fail2zig could not check ${CONFIG_DIR}/config.toml (exit $?)"
  "$DAEMON_STAGED" upgrade-check --config "$CONFIG_DIR/config.toml" || exit $?
  STATE_FILE="$(printf '%s\n' "$effective" | sed -n 's/^config: state_file=//p')"
  SOCKET_PATH="$(printf '%s\n' "$effective" | sed -n 's/^config: socket_path=//p')"
  for path in "$STATE_FILE" "$SOCKET_PATH"; do
    [[ "$path" =~ ^/[a-zA-Z0-9_./-]+$ ]] && [[ "$path/" != */./* ]] && [[ "$path/" != */../* ]] ||
      die "state_file and socket_path must be absolute and contain only letters, digits, /, _, . or - (got: ${path})"
  done
  STATE_DIR="${STATE_FILE%/*}"
  [ -n "$STATE_DIR" ] || die "state_file must not be directly under /"
  state_parent="${STATE_DIR%/*}"
  [ -d "${state_parent:-/}" ] || die "create the parent of the custom state directory first: ${state_parent}"
fi
if [ "$DRY_RUN" -ne 1 ]; then check_stopped; fi
check_state
# Why: The daemon locks its state file with flock (Zig's File.tryLock), so holding fd 9 refuses a running daemon until exit.
if [ "$DRY_RUN" -ne 1 ] && [ -f "$STATE_FILE" ]; then
  require_cmd flock
  exec 9<> "$STATE_FILE"
  flock --exclusive --nonblock 9 || die "native state authority is still running; stop it before upgrading"
fi

if getent group "${SYSTEM_GROUP}" >/dev/null 2>&1; then
  log "group ${SYSTEM_GROUP} already exists"
else
  log "creating system group ${SYSTEM_GROUP}"
  run groupadd --system "${SYSTEM_GROUP}"
fi


if getent passwd "$SYSTEM_USER" >/dev/null; then
  IFS=: read -r _ _ account_uid account_gid _ account_home account_shell < <(getent passwd "$SYSTEM_USER")
  [ "$account_uid" -ne 0 ] && [ "$account_gid" = "$(getent group "$SYSTEM_GROUP" | cut -d: -f3)" ] || die "existing fail2zig account must be non-root with primary group $SYSTEM_GROUP"
  case "$account_shell" in /usr/sbin/nologin|/sbin/nologin|/bin/false) ;; *) die "existing fail2zig account must have a non-login shell" ;; esac
  [ "$account_home" = /nonexistent ] || die "existing fail2zig account must have home /nonexistent"
else
  if [ "$DRY_RUN" -ne 1 ]; then require_cmd useradd; fi
  run useradd --system --gid "$SYSTEM_GROUP" --home-dir /nonexistent --no-create-home --shell /usr/sbin/nologin "$SYSTEM_USER"
fi

# Why: The account may only now exist, so its uid is read and both checks rerun before any ownership change.
if [ "$DRY_RUN" -ne 1 ]; then
  SERVICE_UID="$(id -u "$SYSTEM_USER")"
  check_stopped
  check_state
fi
run install -d -o "$SYSTEM_USER" -g "$SYSTEM_GROUP" -m 0750 "$STATE_DIR"
for path in "$STATE_FILE" "$STATE_FILE-wal" "$STATE_FILE-shm"; do
  require_regular_target "$path"
  if [ -e "$path" ]; then
    run chown --no-dereference "$SYSTEM_USER:$SYSTEM_GROUP" "$path"
    run chmod 0600 "$path"
  fi
done


log "installing executable to ${PREFIX}/bin"
run install -d -o root -g root -m 0755 "${PREFIX}/bin"
run install -o root -g root -m 0755 "${DAEMON_STAGED}" "${PREFIX}/bin/fail2zig"
if [ -e "${PREFIX}/bin/fail2zig-client" ]; then
  log "removing the retired ${PREFIX}/bin/fail2zig-client (one executable now serves every command)"
  run rm -f "${PREFIX}/bin/fail2zig-client"
fi


log "ensuring ${CONFIG_DIR} exists"
run install -d -o root -g "${SYSTEM_GROUP}" -m 0750 "${CONFIG_DIR}"

if [ -f "${WORKDIR}/fail2zig.toml.example" ]; then
  run install -o root -g "${SYSTEM_GROUP}" -m 0640 \
    "${WORKDIR}/fail2zig.toml.example" "${CONFIG_DIR}/fail2zig.toml.example"

  require_regular_target "${CONFIG_DIR}/config.toml"
  if [ -f "${CONFIG_DIR}/config.toml" ]; then
    log "existing ${CONFIG_DIR}/config.toml bytes preserved; set administrator-owned service-readable permissions"
    run chown root:"$SYSTEM_GROUP" "${CONFIG_DIR}/config.toml"
    run chmod 0640 "${CONFIG_DIR}/config.toml"
  else
    log "seeding ${CONFIG_DIR}/config.toml from example"
    run install -o root -g "${SYSTEM_GROUP}" -m 0640 \
      "${WORKDIR}/fail2zig.toml.example" "${CONFIG_DIR}/config.toml"
  fi
fi


log "installing man pages under ${MAN_DIR}"
run install -d -o root -g root -m 0755 "${MAN_DIR}/man1" "${MAN_DIR}/man5"
run install -o root -g root -m 0644 "${WORKDIR}/fail2zig.1" "${MAN_DIR}/man1/fail2zig.1"
run install -o root -g root -m 0644 "${WORKDIR}/fail2zig.toml.5" "${MAN_DIR}/man5/fail2zig.toml.5"

log "installing license and dependency notices under ${DOC_DIR}"
run install -d -o root -g root -m 0755 "${DOC_DIR}"
run install -o root -g root -m 0644 "${WORKDIR}/LICENSE" "${DOC_DIR}/LICENSE"
run install -o root -g root -m 0644 "${WORKDIR}/SQLITE-NOTICE.md" "${DOC_DIR}/SQLITE-NOTICE.md"
if [ -e "${DOC_DIR}/COPYING.date-profile" ]; then
  log "removing the retired ${DOC_DIR}/COPYING.date-profile (the data it covered is no longer shipped)"
  run rm -f "${DOC_DIR}/COPYING.date-profile"
fi


log "installing ${SYSTEMD_DIR}/fail2zig.service"
sed -e "s|^Group=.*|Group=${SYSTEM_GROUP}|" \
    -e "s|^ExecStart=.*|ExecStart=${PREFIX}/bin/fail2zig --config ${CONFIG_DIR}/config.toml|" \
    "${WORKDIR}/fail2zig.service" > "${WORKDIR}/fail2zig.service.rendered"
run install -d -o root -g root -m 0755 "$SYSTEMD_DIR"
run install -o root -g root -m 0644 "${WORKDIR}/fail2zig.service.rendered" "${SYSTEMD_DIR}/fail2zig.service"

if command -v systemctl >/dev/null 2>&1; then
  log "reloading systemd"
  run systemctl daemon-reload
else
  log "systemctl not found — skipping daemon-reload"
fi

GRANT_NOTICE=""
socket_dir="${SOCKET_PATH%/*}"
if command -v systemctl >/dev/null 2>&1 && { [ "$STATE_DIR" != /var/lib/fail2zig ] || [ "$socket_dir" != /run/fail2zig ]; }; then
  writable="$(systemctl show fail2zig.service -p ReadWritePaths --value 2>/dev/null || :)"
  runtime="$(systemctl show fail2zig.service -p RuntimeDirectory --value 2>/dev/null || :)"
  needs_grant=0
  for dir in "$STATE_DIR" "$socket_dir"; do
    case "$dir" in /var/lib/fail2zig|/run/fail2zig) continue ;; esac
    covered=0
    case "$dir" in
      /run/*)
        for entry in $runtime; do [ "/run/$entry" = "$dir" ] && covered=1; done
        [ "$covered" = 1 ] || needs_grant=1 ;;
      *)
        for entry in $writable; do
          # Why: systemd.exec(5) allows a "-" or "+" prefix on ReadWritePaths= entries.
          entry="${entry#-}"; entry="${entry#+}"
          case "$dir/" in "${entry%/}/"*) covered=1 ;; esac
        done
        [ "$covered" = 1 ] || needs_grant=1 ;;
    esac
  done
  if [ "$needs_grant" = 1 ]; then
    lines=()
    if [ "$STATE_DIR" != /var/lib/fail2zig ]; then
      writable_dirs="$STATE_DIR"
      case "$socket_dir" in /run/*) ;; *) writable_dirs="$writable_dirs $socket_dir" ;; esac
      lines+=("ReadWritePaths=" "ReadWritePaths=$writable_dirs /run/fail2zig" "StateDirectory=")
    else
      case "$socket_dir" in /run/*) ;; *) lines+=("ReadWritePaths=$socket_dir") ;; esac
    fi
    case "$socket_dir" in /run/fail2zig) ;; /run/*) lines+=("RuntimeDirectory=${socket_dir#/run/}") ;; esac
    GRANT_NOTICE="Before starting: the service unit does not yet let fail2zig write its configured directories.
Add this override with 'sudo systemctl edit fail2zig.service':
  [Service]"
    for line in "${lines[@]}"; do GRANT_NOTICE="${GRANT_NOTICE}
  ${line}"; done
    GRANT_NOTICE="${GRANT_NOTICE}
See \"Custom state directory under systemd\" in docs/operations/installation.md."
  fi
fi


cat <<SUMMARY

----------------------------------------------------------------------
fail2zig installed successfully.
----------------------------------------------------------------------

  Executable:   ${PREFIX}/bin/fail2zig
  Config dir:   ${CONFIG_DIR}
  Unit file:    ${SYSTEMD_DIR}/fail2zig.service
  Man pages:    ${MAN_DIR}/man1/fail2zig.1, ${MAN_DIR}/man5/fail2zig.toml.5
  Notices:      ${DOC_DIR}

The service runs as fail2zig:${SYSTEM_GROUP}. No service was started or enabled.
For future upgrades: stop fail2zig and every foreground writer, back up the complete
native SQLite state, run this installer, then start after reviewing configuration.
The configured native SQLite state file and its directory receive ownership changes.

Next steps (review the config before starting the daemon):

  sudo "\${EDITOR:-vi}" ${CONFIG_DIR}/config.toml
  sudo systemctl enable --now fail2zig
  sudo systemctl status fail2zig

Verify the daemon sees your jails:

  sudo fail2zig status
  sudo fail2zig list

Documentation: https://github.com/${REPO}
----------------------------------------------------------------------
SUMMARY
[ -z "$GRANT_NOTICE" ] || printf '\n%s\n' "$GRANT_NOTICE"

#!/bin/sh
# SPDX-License-Identifier: MPL-2.0
# Run inside the disposable final runner container as its normal user,
# with the same read-only root and fresh writable mount shape as runtime.
set -eu

expected_version=$1
test "$(id -u)" = 65532 || exit 21
test "$(id -g)" = 65532 || exit 21
test "$(find /opt/actions-runner -type f -name Runner.Listener | wc -l)" = 1 || exit 22
test ! -e /opt/actions-runner/_work || exit 22
test ! -e /opt/actions-runner/_update || exit 22
test -f /opt/portable-ghar/runner.READY || exit 22
test -f /opt/portable-ghar/runner.tree-lock || exit 22
test -f /opt/portable-ghar/runner.runtime-lock.json || exit 22
test "$(/usr/local/bin/portable-ghar-runner-gate verify-image-overlay)" = "$expected_version" || exit 23

# Runner.Listener opens the diagnostic directory before parsing --version.
# The sealed image contains an intentional dangling _diag overlay. Provision
# only its writable target in the disposable runner, not in the sealed tree.
mkdir -m 0700 /runner/_diag || exit 24
# Keep upstream output private while distinguishing execution failures from
# incorrect version output. Report only fixed classes, never output text.
if listener_version="$(/opt/actions-runner/bin/Runner.Listener --version 2>/runner/_diag/inspection.stderr)"; then
  test "$listener_version" = "$expected_version" || exit 29
else
  listener_status=$?
  # Certain startup errors are written only to the runner's private log.
  # Match a fixed category; neither log content nor path is returned.
  listener_private() {
    printf '%s\n' "$listener_version"
    cat /runner/_diag/inspection.stderr
    for trace in /runner/_diag/Runner_*.log; do
      if [ -f "$trace" ]; then cat "$trace"; fi
    done
  }
  listener_has() {
    listener_private | grep -Eqi "$1"
  }
  case "$listener_status" in
  126 | 127) exit 31 ;;
  esac
  if listener_has 'permission to read the directory contents is required|permission denied|UnauthorizedAccessException|access to the path .* is denied'; then
    exit 27
  fi
  if listener_has 'IOException|file already exists|could not find a part of the path|read-only file system'; then
    exit 28
  fi
  if listener_has 'libicu|libssl|libhostfxr|libhostpolicy|GLIBC_|coreclr|runtime initialization'; then
    exit 30
  fi
  if listener_has 'SocketException|HttpRequestException|Name or service not known|Temporary failure in name resolution'; then
    exit 33
  fi
  if listener_has 'FileNotFoundException|DirectoryNotFoundException|DllNotFoundException|BadImageFormatException'; then
    # The container has no secrets, no network, and no host mounts. Report
    # only a bounded identity of a public assembly/library from a recognized
    # upstream exception form; never output the line or arbitrary paths.
    missing_class="$(listener_private | grep -Eo 'FileNotFoundException|DirectoryNotFoundException|DllNotFoundException|BadImageFormatException' | head -n 1)"
    missing_name="$(listener_private | sed -nE \
      -e "s/.*File name: '([^']+)'.*/\1/p" \
      -e "s/.*(Could not load file or assembly|Unable to load shared library|Could not find file|Could not find a part of the path) '([^']+)'.*/\2/p" | head -n 1)"
    missing_name="${missing_name%%,*}"
    case "$missing_name" in
    /opt/actions-runner/* | /usr/lib/* | /lib/*) missing_name="${missing_name##*/}" ;;
    /runner/*) missing_name=runner-path ;;
    /tmp/*) missing_name=tmp-path ;;
    /root/*) missing_name=root-path ;;
    /proc/*) missing_name=proc-path ;;
    /etc/*) missing_name=etc-path ;;
    /dev/*) missing_name=dev-path ;;
    esac
    case "$missing_name" in
    System.* | Microsoft.* | GitHub.* | Runner.* | lib*.so* | runner-path | tmp-path | root-path | proc-path | etc-path | dev-path)
      case "$missing_name" in *[!A-Za-z0-9_.-]*) missing_name=other ;; esac
      if [ "${#missing_name}" -gt 96 ]; then missing_name=other; fi
      ;;
    *) missing_name=other ;;
    esac
    # Only public .NET/vendor method identifiers, with no arguments, paths
    # or exception text. Identify the actual throw site for missing-file errors.
    methods="$(listener_private | sed -nE 's/^[[:space:]]*at ((System|Microsoft|GitHub)[.][A-Za-z0-9_.+]+)[(].*/\1/p' |
      awk 'length($0) <= 96 && n < 4 {printf "%s%s", n++ ? "," : "", $0}')"
    if [ -z "$methods" ]; then methods=unavailable; fi
    printf 'runner-inspection-detail:class=%s:file=%s:exit=%s:methods=%s\n' "$missing_class" "$missing_name" "$listener_status" "$methods" >&2
    exit 34
  fi
  if listener_has 'Arguments parsed'; then
    if listener_has 'ExecuteCommand'; then exit 36; fi
    exit 35
  fi
  if listener_has 'Validating directory permissions for:'; then exit 37; fi
  # Linux apphost error codes can also be >=128; do not mislabel
  # a numeric exit as a proven Unix signal. Carry only the status byte.
  if [ "$listener_status" -ge 128 ] && [ "$listener_status" -le 255 ]; then
    exit "$listener_status"
  fi
  exit 25
fi
test "$(/usr/local/bin/portable-ghar-runner-gate verify-image-overlay)" = "$expected_version" || exit 26

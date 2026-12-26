#!/bin/sh
# SPDX-License-Identifier: MPL-2.0
# Run inside the disposable final runner container as its normal user.
set -eu

expected_version=$1
test "$(id -u)" = 65532 || exit 21
test "$(id -g)" = 65532 || exit 21
# Some .NET runtime facilities resolve the home via the passwd database,
# not merely HOME. The fixed numeric identity must have its locked entry.
test "$(getent passwd 65532)" = 'portable-ghar:!:65532:65532::/runner:/usr/sbin/nologin' || exit 21
test "$(getent group 65532)" = 'portable-ghar:x:65532:' || exit 21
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
  listener_has() {
    {
      printf '%s\n' "$listener_version"
      cat /runner/_diag/inspection.stderr
      for trace in /runner/_diag/Runner_*.log; do
        if [ -f "$trace" ]; then cat "$trace"; fi
      done
    } | grep -Eqi "$1"
  }
  case "$listener_status" in
  126 | 127) exit 31 ;;
  esac
  if [ "$listener_status" -ge 128 ]; then exit 32; fi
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
    exit 34
  fi
  if listener_has 'Arguments parsed'; then
    if listener_has 'ExecuteCommand'; then exit 36; fi
    exit 35
  fi
  if listener_has 'Validating directory permissions for:'; then exit 37; fi
  exit 25
fi
test "$(/usr/local/bin/portable-ghar-runner-gate verify-image-overlay)" = "$expected_version" || exit 26

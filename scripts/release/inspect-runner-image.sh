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

# Upstream HostContext reads .credentials and .runner before parsing args.
# .NET File.Exists reports a dangling symlink as existing. This disposable,
# disconnected version smoke supplies only valid, noncredential fixture
# targets in /runner; real invocations stage the actual admitted JIT bytes.
umask 077
mkdir -m 0700 /runner/_diag || exit 24
printf '%s\n' 'null' >/runner/.credentials || exit 24
printf '%s\n' '{"agentId":0,"poolId":0}' >/runner/.runner || exit 24
listener_version="$(/opt/actions-runner/bin/Runner.Listener --version)" || exit 25
test "$listener_version" = "$expected_version" || exit 25
test "$(/usr/local/bin/portable-ghar-runner-gate verify-image-overlay)" = "$expected_version" || exit 26

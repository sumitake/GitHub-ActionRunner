#!/bin/sh
# SPDX-License-Identifier: MPL-2.0
# Run inside the disposable final runner container as its normal user.
set -eu

expected_version=$1
test "$(id -u)" = 65532
test "$(id -g)" = 65532
test "$(find /opt/actions-runner -type f -name Runner.Listener | wc -l)" = 1
test ! -e /opt/actions-runner/_work
test ! -e /opt/actions-runner/_update
test -f /opt/portable-ghar/runner.READY
test -f /opt/portable-ghar/runner.tree-lock
test -f /opt/portable-ghar/runner.runtime-lock.json
test "$(/usr/local/bin/portable-ghar-runner-gate verify-image-overlay)" = "$expected_version"

# Runner.Listener opens the diagnostic directory before parsing --version.
# The sealed image contains an intentional dangling _diag overlay. Provision
# only its writable target in the disposable runner, not in the sealed tree.
mkdir -m 0700 /runner/_diag
test "$(/opt/actions-runner/bin/Runner.Listener --version)" = "$expected_version"
test "$(/usr/local/bin/portable-ghar-runner-gate verify-image-overlay)" = "$expected_version"

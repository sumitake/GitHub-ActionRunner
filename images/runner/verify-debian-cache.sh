#!/bin/sh
# SPDX-License-Identifier: MPL-2.0
# The directory name is not authority. Bind offline bytes to the reviewed
# immutable snapshot; APT subsequently verifies the Debian signature chain.
set -eu
fail() {
  printf '%s\n' 'runner snapshot cache unavailable' >&2
  exit 1
}
[ "$#" -eq 2 ] || fail
cache=$1
[ "$2" = 20261224T000000Z ] || fail
case "$cache" in /*) ;; *) fail ;; esac
[ -d "$cache" ] || fail
[ ! -L "$cache" ] || fail
verify() {
  expected=$1
  relative=$2
  path="$cache/$relative"
  [ -f "$path" ] || fail
  [ ! -L "$path" ] || fail
  printf '%s  %s\n' "$expected" "$path" | sha256sum -c --status || fail
}
verify 77737fa4b34f2693e982cc9ee35736816c35a7778fc2d326cc1bbf5b301fe1aa archive/debian/20261224T000000Z/dists/bookworm/InRelease
verify f78338fcd88f02366d90618895c5f57dca8411b33b709a78eb8c01f419c41555 archive/debian/20261224T000000Z/dists/bookworm-updates/InRelease
verify 507094dca5144ab05316499523ea28dfbcf8b9abfc291a1cc45661e53df0e462 archive/debian-security/20261224T000000Z/dists/bookworm-security/InRelease

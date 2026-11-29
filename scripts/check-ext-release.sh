#!/usr/bin/env bash
# Checks release packages of the extension: no test file, no test-only page, no
# fixed extension UUID, no test name, a shared/features.mjs with exactly the
# features a release has on (the `save` feature is required, and so are its
# capture script and the sources it is joined from; the `unlock` feature is
# required too, with its window page and its PIN store, and no file other than
# the PIN store may name its database except to delete it; the `passkeys` feature
# is required too, with every file of it except the test-only chooser page, which a release
# leaves out like any test-only file; the `edit` feature is refused until its gate: no file of
# it, and its generated modules only as the build writes them with the feature off), and a manifest.json
# with only the release keys and the
# permissions of manifest/permissions.allow.json (no content script, no
# web-accessible resource, no externally_connectable). Takes .xpi files or
# unpacked folders; without arguments it checks every
# extension/dist/ferret-*-release.xpi. It also reads the record that the build writes beside a
# package (<name>.wasm.json): a package without one, from a source other than the lock, or with a
# digest or version other than web/wasm.lock.json's, is refused.
#
#   scripts/check-ext-release.sh [package ...]
set -euo pipefail

cd "$(dirname "$0")/.."

if [ "$#" -eq 0 ]; then
  shopt -s nullglob
  set -- extension/dist/ferret-*-release.xpi
  if [ "$#" -eq 0 ]; then
    echo "check-ext-release: no release package in extension/dist (build one first)" >&2
    exit 1
  fi
fi

exec node extension/scripts/build.mjs --check-release "$@"

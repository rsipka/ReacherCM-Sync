#!/usr/bin/env bash
set -euo pipefail

if [[ $# -ne 1 ]]; then
  printf 'Usage: %s OUTPUT_ARCHIVE\n' "$0" >&2
  exit 2
fi

output=$1
staging=$(mktemp -d)
trap 'rm -rf -- "$staging"' EXIT
prefix=reachersync-source

# Run from the checkout of the exact version used to build the executable.
git archive --format=tar --prefix="$prefix/" HEAD | tar -xf - -C "$staging"
(
  cd "$staging/$prefix"
  go mod vendor -o vendor
)
tar -czf "$output" -C "$staging" "$prefix"

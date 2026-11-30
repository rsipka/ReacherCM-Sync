#!/usr/bin/env bash
set -euo pipefail

if (( $# < 1 || $# > 2 )); then
  printf 'Usage: %s OUTPUT_ARCHIVE [EXPORTED_SOURCE_DIRECTORY]\n' "$0" >&2
  exit 2
fi

output=$1
staging=$(mktemp -d)
trap 'rm -rf -- "$staging"' EXIT
prefix=reachersync-source

umask 022
if [[ $# == 2 ]]; then
  cp -a -- "$2" "$staging/$prefix"
else
  # Run from the exact revision used to build the executable.
  git -c tar.umask=0022 archive --format=tar --prefix="$prefix/" HEAD | tar -xf - -C "$staging"
fi
export SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH:-$(git show -s --format=%ct HEAD)}
(
  cd "$staging/$prefix"
  go mod vendor -o vendor
)
bash "$(dirname "$0")/release-tar.sh" "$output" "$staging" "$prefix"

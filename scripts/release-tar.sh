#!/usr/bin/env bash
set -euo pipefail

output=$1
directory=$2
shift 2
LC_ALL=C tar --sort=name --format=gnu --mtime="@${SOURCE_DATE_EPOCH:?}" \
  --owner=0 --group=0 --numeric-owner --mode='u+rwX,go+rX,go-w' \
  -cf - -C "$directory" -- "$@" | gzip -n -9 > "$output"

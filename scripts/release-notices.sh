#!/usr/bin/env bash
set -euo pipefail

if [[ $# -ne 1 ]]; then
  printf 'Usage: %s OUTPUT_DIRECTORY\n' "$0" >&2
  exit 2
fi

out=$1
mkdir -p "$out"
cp LICENSE "$out/ReacherCM-Sync.txt"

icon_notice=internal/portal/static/reachercm-icon.LICENSE.txt
if [[ -f "$icon_notice" ]]; then
  cp "$icon_notice" "$out/portal-icon.txt"
fi

goroot=$(go env GOROOT)
mkdir -p "$out/go"
cp "$goroot/LICENSE" "$goroot/PATENTS" "$out/go/"
{
  go version
  printf 'Go source: https://go.dev/dl/\n\n'
  printf 'Go modules linked into the Reacher CM Sync executable\n'
} > "$out/COMPONENTS.txt"

modules=$(go list -buildvcs=false -mod=readonly -deps \
  -f '{{with .Module}}{{if not .Main}}{{.Path}}{{"\t"}}{{.Version}}{{"\t"}}{{.Dir}}{{end}}{{end}}' \
  ./cmd/reachersync ./cmd/reacherlink | LC_ALL=C sort -u)
shopt -s nullglob
while IFS=$'\t' read -r module version directory; do
  [[ -n "$module" ]] || continue
  files=("$directory"/LICENSE* "$directory"/LICENCE* "$directory"/COPYING* \
         "$directory"/NOTICE* "$directory"/PATENTS* "$directory"/UNLICENSE*)
  if (( ${#files[@]} == 0 )); then
    printf 'No license notice found for %s %s\n' "$module" "$version" >&2
    exit 1
  fi
  destination="$out/modules/$module"
  mkdir -p "$destination"
  cp "${files[@]}" "$destination/"
  printf '%s %s\n' "$module" "$version" >> "$out/COMPONENTS.txt"
done <<< "$modules"

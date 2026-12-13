#!/usr/bin/env bash
set -euo pipefail

if (( $# != 2 )); then
  printf 'Usage: %s VERSION RELEASE_DIRECTORY\n' "$0" >&2
  exit 2
fi

version=$1
release=$(cd -- "$2" && pwd -P)
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
syft=docker.io/anchore/syft:v1.57.2@sha256:e97e20b6e6d1699c60296b66ab337941724f9bd06ac279d893eda89601fc4b2a

tar -xzf "$release/reachersync-linux-amd64.tar.gz" -C "$work" reachersync
tar -xzf "$release/reacherlink-linux-amd64.tar.gz" -C "$work" reacherlink

scan() {
  local artifact=$1 target=$2 digest=$3 output="$work/$1.cdx.json"
  if [[ ! "$digest" =~ ^[a-f0-9]{64}$ ]]; then
    printf 'Missing or invalid distribution digest for %s\n' "$artifact" >&2
    return 1
  fi

  docker run --rm --platform linux/amd64 --network none \
    --mount "type=bind,src=$release,dst=/release,readonly" \
    --mount "type=bind,src=$work,dst=/standalone,readonly" \
    --env SYFT_CHECK_FOR_APP_UPDATE=false \
    "$syft" scan "$target" --source-name "$artifact" --source-version "$version" -o cyclonedx-json \
    | jq -S --arg digest "$digest" '
      del(.serialNumber, .metadata.timestamp)
      | .metadata.component.properties += [{
          "name": "org.reachercm.distribution.sha256",
          "value": $digest
        }]
    ' > "$output"

  if ! jq -e '.bomFormat == "CycloneDX" and any(.components[]; (.purl // "") | startswith("pkg:golang/"))' "$output" >/dev/null; then
    printf 'The SBOM for %s does not contain Go packages\n' "$artifact" >&2
    return 1
  fi
  if [[ "$artifact" == reachercm-sync-backup ]] &&
    ! jq -e 'any(.components[]; (.purl // "") | startswith("pkg:deb/"))' "$output" >/dev/null; then
    printf 'The backup image SBOM does not contain Debian packages\n' >&2
    return 1
  fi
}

archive_sum=$(sha256sum "$release/reachersync-linux-amd64.tar.gz")
scan reachersync-linux-amd64 file:/standalone/reachersync "${archive_sum%% *}"
scan reachercm-sync oci-dir:/release/app "$(awk '$2 == "app" { sub(/^sha256:/, "", $1); print $1 }' "$release/IMAGE-DIGESTS")"
link_sum=$(sha256sum "$release/reacherlink-linux-amd64.tar.gz")
scan reacherlink-linux-amd64 file:/standalone/reacherlink "${link_sum%% *}"
scan reachercm-sync-link-agent oci-dir:/release/link-agent "$(awk '$2 == "link-agent" { sub(/^sha256:/, "", $1); print $1 }' "$release/IMAGE-DIGESTS")"
scan reachercm-sync-backup oci-dir:/release/backup "$(awk '$2 == "backup" { sub(/^sha256:/, "", $1); print $1 }' "$release/IMAGE-DIGESTS")"
mv -- "$work/"*.cdx.json "$release/"

#!/usr/bin/env bash
set -euo pipefail
umask 022

if (( $# < 3 )); then
  printf 'Usage: %s VERSION SOURCE_URL OUTPUT_DIRECTORY [archives|app|backup|link-agent ...]\n' "$0" >&2
  exit 2
fi

version=$1
source_url=$2
out=$3
shift 3
if (( $# == 0 )); then
  set -- archives app backup link-agent
fi
for target in "$@"; do
  case "$target" in
    archives|app|backup|link-agent) ;;
    *) printf 'Unknown release target: %s\n' "$target" >&2; exit 2 ;;
  esac
done

root=$(git -C "$(dirname "$0")" rev-parse --show-toplevel)
revision=$(git -C "$root" rev-parse HEAD)
epoch=$(git -C "$root" show -s --format=%ct "$revision")
mkdir -p -- "$out"
out=$(cd -- "$out" && pwd -P)
if [[ -n $(ls -A -- "$out") ]]; then
  printf 'Use an empty output directory: %s\n' "$out" >&2
  exit 2
fi

context=$(mktemp -d)
builder=
cleanup() {
  if [[ -n "$builder" ]]; then
    docker buildx rm "$builder" >/dev/null || true
  fi
  rm -rf -- "$context"
}
trap cleanup EXIT
git -C "$root" -c tar.umask=0022 archive --format=tar "$revision" | tar -xf - -C "$context"
builder=$(docker buildx create --driver docker-container \
  --driver-opt image=docker.io/moby/buildkit:v0.35.1@sha256:baf6138eb8c37644800c7c913fba051e840ebb9ba13eaf92d92ef9a1712d0b4c)

build_options=(
  --builder "$builder"
  --platform linux/amd64
  --provenance=false
  --sbom=false
  --build-arg "SOURCE_DATE_EPOCH=$epoch"
  --build-arg "BUILD_VERSION=$version"
  --build-arg "BUILD_COMMIT=$revision"
  --build-arg "BUILD_SOURCE_URL=$source_url"
)

# Keep the archive exporter isolated from the OCI image exporters.
for target in "$@"; do
  if [[ "$target" == archives ]]; then
    docker buildx build "${build_options[@]}" --target archives \
      --output "type=local,dest=$out" "$context"
    continue
  fi
  mkdir -- "$out/$target"
  docker buildx build "${build_options[@]}" --target "$target" \
    --label "org.opencontainers.image.source=$source_url" \
    --label "org.opencontainers.image.revision=$revision" \
    --label "org.opencontainers.image.version=$version" \
    --label org.opencontainers.image.licenses=AGPL-3.0-only \
    --output type=oci,oci-mediatypes=true,rewrite-timestamp=true,dest=- "$context" \
    | tar -xf - -C "$out/$target"
  digest=$(jq -er '.manifests | select(length == 1) | .[0]
    | select(.mediaType == "application/vnd.oci.image.manifest.v1+json") | .digest' "$out/$target/index.json")
  printf '%s  %s\n' "$digest" "$target" >> "$out/IMAGE-DIGESTS"
done

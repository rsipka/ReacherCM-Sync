#!/usr/bin/env bash
set -euo pipefail

owner=${GITHUB_REPOSITORY_OWNER,,}
app=${GITHUB_REPOSITORY#*/}
app=${app,,}
backup="$app-backup"
marker="nightly-$NIGHTLY_REVISION"

versions() {
  gh api --paginate "users/$owner/packages/container/$1/versions?per_page=100" | jq -cs 'add // []'
}

has_tag() {
  jq -e --arg tag "$1" 'any(.[]; .metadata.container.tags | index($tag) != null)' >/dev/null
}

current_nightly() {
  jq -e --arg marker "$marker" 'any(.[]; .metadata.container.tags | (index("nightly") != null and index($marker) != null))' >/dev/null
}

case ${1:-} in
  plan)
    app_versions=$(versions "$app")
    backup_versions=$(versions "$backup")
    build_app=false
    build_backup=false
    publish=false
    has_tag "$marker" <<< "$app_versions" || build_app=true
    has_tag "$marker" <<< "$backup_versions" || build_backup=true
    if ! current_nightly <<< "$app_versions" || ! current_nightly <<< "$backup_versions"; then
      publish=true
    fi
    printf '%s\n' "build_app=$build_app" "build_backup=$build_backup" "publish=$publish" >> "$GITHUB_OUTPUT"
    if [[ $publish == false ]]; then
      printf 'Nightly already points to %s for both images.\n' "$NIGHTLY_REVISION"
    fi
    ;;
  prune)
    # Package version metadata can lag behind a registry push.
    for attempt in {1..6}; do
      app_versions=$(versions "$app")
      backup_versions=$(versions "$backup")
      if current_nightly <<< "$app_versions" && current_nightly <<< "$backup_versions"; then
        break
      fi
      if [[ $attempt == 6 ]]; then
        echo "::error::Both nightly aliases must point to $marker before pruning."
        exit 1
      fi
      sleep 5
    done

    for package in "$app" "$backup"; do
      route="users/$owner/packages/container/$package/versions"
      listing=$app_versions
      [[ $package == "$app" ]] || listing=$backup_versions
      candidates=$(jq -r --arg marker "$marker" '
        .[] | select(.metadata.container.tags | length > 0 and
          index($marker) == null and all(.[]; test("^nightly-[0-9a-f]{40}$"))) | .id
      ' <<< "$listing")
      while IFS= read -r id; do
        [[ -n $id ]] || continue
        version=$(gh api "$route/$id")
        if jq -e --arg marker "$marker" '
          .metadata.container.tags | length > 0 and index($marker) == null and
          all(.[]; test("^nightly-[0-9a-f]{40}$"))
        ' <<< "$version" >/dev/null; then
          gh api --method DELETE "$route/$id" --silent
          printf 'Removed superseded nightly version %s of %s.\n' "$id" "$package"
        fi
      done <<< "$candidates"
    done
    ;;
  *)
    printf 'Usage: %s plan|prune\n' "$0" >&2
    exit 2
    ;;
esac

# Public release

## Prepare the release

1. Merge and test the release changes. Use a new version tag for the first public build. Check that the release has `reachersync-linux-amd64.tar.gz`, `reachersync-source.tar.gz`, `SHA256SUMS`, and `IMAGE-DIGESTS`. Also check for the three CycloneDX SBOMs below. The Linux archive contains the AGPL license and dependency notices, and the source archive contains vendored Go modules. Both container images include the Sync notices under `/licenses`.
2. Review the existing release tags and package versions before exposing them. Older archives and images remain as originally built. For versions you intend to distribute publicly, provide their exact source and license notices alongside the existing binaries, or keep legacy packages private and distribute prepared builds through separate public packages.
3. Verify that the portal's **Source code** link points to the repository and exact commit of the running build. For a modified build from a fork, pass the fork's URL as `BUILD_SOURCE_URL` and supply its exact revision using `BUILD_COMMIT`. Publish the corresponding source for that build alongside the distribution.

To build the standalone server offline, extract `reachersync-source.tar.gz`, install the Go toolchain listed in its `go.mod`, and run this from the extracted source directory:

```sh
CGO_ENABLED=0 GOPROXY=off go build -buildvcs=false -mod=vendor -trimpath ./cmd/reachersync
```

When preparing materials for an older tag, use a separate checkout of that tag and run these scripts from its root. Set `release_tools` to the absolute `scripts` directory in the prepared release checkout. Use the Go version specified in the old tag's `go.mod`.

```sh
output=$(mktemp -d)
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 bash "$release_tools/release-notices.sh" "$output/licenses"
bash "$release_tools/release-source.sh" "$output/reachersync-source.tar.gz"
tar -czf "$output/reachersync-license-notices.tar.gz" -C "$output" licenses
(
  cd "$output"
  sha256sum reachersync-source.tar.gz reachersync-license-notices.tar.gz > SOURCE-SHA256SUMS
)
```

Attach these files to the matching historical GitHub release before distributing its existing build. Keep the original binary, image digest, and checksum intact.

## Reproduce a published build

Use an x86-64 Linux host with Docker, Buildx, Git, and jq. In a checkout of the release repository, substitute the version tag you want to verify.

```bash
tag=v1.2.3
git switch --detach "$tag"
output=$(mktemp -d)
bash scripts/build-release.sh "$tag" https://github.com/rsipka/ReacherCM-Sync "$output"
```

Compare the generated `SHA256SUMS` and `IMAGE-DIGESTS` with the files attached to that GitHub release. The image digest next to `app` identifies the `reachercm-sync` manifest. The digest next to `backup` identifies the `reachercm-sync-backup` manifest. The build also exports both OCI layouts locally. It creates a fresh builder using pinned BuildKit, Go, and PostgreSQL images, uses the checked-out commit's timestamp, and exports only the committed source.

The release workflow builds twice and compares the two archives and OCI manifests before publishing. It copies the verified image layouts to GHCR with their digests preserved. For reproducibility, use the version tag and exact source revision. The `latest`, `edge`, and `nightly` tags can point to different revisions over time.

## Software bills of materials

Download the CycloneDX JSON SBOMs from the same GitHub release as the artifacts.

| File | Inventory | Digest to check |
| --- | --- | --- |
| `reachersync-linux-amd64.cdx.json` | Standalone Linux server binary | The Linux archive's SHA-256 in `SHA256SUMS` |
| `reachercm-sync.cdx.json` | App container image | `app` in `IMAGE-DIGESTS` |
| `reachercm-sync-backup.cdx.json` | Backup worker image, including its Debian packages | `backup` in `IMAGE-DIGESTS` |

Each SBOM records its distribution artifact digest in the `org.reachercm.distribution.sha256` metadata property. To regenerate the SBOMs after rebuilding a tagged release, run:

```bash
bash scripts/release-sbom.sh "$tag" "$output"
```

The workflow scans the finished artifacts with a pinned Syft image. It publishes the SBOMs as separate release downloads so the image manifests and archive checksums remain reproducible.

## Switch GitHub and GHCR visibility

Repository visibility and package visibility are separate. Start with the repository so the release's corresponding source is available when the images become public.

1. In the repository's **Settings → General → Danger Zone**, make ReacherCM-Sync public.
2. Open **Package settings → Danger Zone → Change visibility** separately for `reachercm-sync` and `reachercm-sync-backup`. Set both to **Public**. GitHub does not let you return a public package to private.
3. Pull both images using a new empty Docker config to verify anonymous access. Use the public release's exact tag. Check `latest` for the latest stable release, or `edge` for a prerelease.

```sh
tag=REPLACE_WITH_PUBLIC_RELEASE_TAG
anonymous_config=$(mktemp -d)
docker --config "$anonymous_config" pull --platform linux/amd64 "ghcr.io/rsipka/reachercm-sync:$tag"
docker --config "$anonymous_config" pull --platform linux/amd64 "ghcr.io/rsipka/reachercm-sync-backup:$tag"
```

To repair or initialize `latest` for both images, run **Actions → Build and release → Run workflow** and select **stable**. This copies the two images from the latest stable GitHub release.

[GitHub repository visibility](https://docs.github.com/en/repositories/managing-your-repositorys-settings-and-features/managing-repository-settings/setting-repository-visibility) · [GHCR package visibility](https://docs.github.com/en/packages/learn-github-packages/configuring-a-packages-access-control-and-visibility)

## Nightly images

GitHub Actions checks `main` daily at **03:17 Europe/Prague**. It skips builds and image pushes when both nightly aliases already point to that commit. To check immediately, use **Actions → Build and release → Run workflow** and select **nightly**.

The app and backup worker each publish one nightly package version with two tags, `nightly` and `nightly-<commit>`. The commit tag lets the workflow identify versions that belong to this channel. After both new aliases are available, the workflow deletes older versions that carry only nightly commit tags. Stable versions and prereleases keep their own tags and retention. GitHub can reject deletion of a heavily downloaded package version. If cleanup fails, the workflow reports the error and can retry without rebuilding the current images.

## Configure public contribution controls

- Under **Settings → Rules → Rulesets**, apply an active branch ruleset to `main`. Require a pull request and the **Compile, test, and build images** status check. Block force pushes and deletion. Select any review requirements and emergency bypasses that fit the maintainer setup.
- Apply a tag ruleset to `v*`. Restrict creation, updates, and deletion to the maintainer release process. GitHub Actions publishes the artifacts when that process pushes a version tag.
- Under **Settings → Advanced Security**, enable private vulnerability reporting and verify that the reporting link in [SECURITY.md](../SECURITY.md) works from a non-maintainer account. Review secret scanning, push protection, and Dependabot alerts after the switch.
- Keep the default Actions token read-only and review external-workflow approval settings. Public repository jobs use GitHub-hosted runners even if `SELF_HOSTED_RUNNER` was set for the private repository. The release job requests write access to contents and packages for publishing only.

[GitHub rulesets](https://docs.github.com/en/repositories/configuring-branches-and-merges-in-your-repository/managing-rulesets/about-rulesets) · [Private vulnerability reporting](https://docs.github.com/en/code-security/how-tos/report-and-fix-vulnerabilities/configure-vulnerability-reporting/configure-for-a-repository)

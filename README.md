# Reacher CM Sync

Reacher CM Sync is the self-hosted account portal and sync server for [Reacher CM](https://github.com/rsipka/ReacherCM). It enrolls installations, syncs app preferences, and stores encrypted personal and organization vaults. The portal manages accounts, device access, vault grants, and restore requests. Reacher CM opens and edits the encrypted vaults.

## Documentation

| Who | Start here |
| --- | --- |
| Server operators | [Self-hosting](docs/self-hosting.md) covers setup, HTTPS, sign-in, upgrades, and backups. Start with [building from source](docs/self-hosting.md#build-from-source) if you do not have access to the published images. |
| Reacher CM users | [Device enrollment](docs/device-enrollment.md), [personal vault sync and restore](docs/vault-bundles.md), [organization vaults](docs/organizations.md), and [Reacher Link agents](docs/reacher-link.md) for reaching private networks, and the [web app (beta)](docs/web-app.md). |
| Operators and users planning an upgrade | [Server and client compatibility](docs/compatibility.md) and [data visibility and recovery](docs/data-and-recovery.md). |
| Contributors and client developers | [OpenAPI 3.1 contract](docs/openapi.yaml), [preferences API](docs/preferences-api.md), [terminal history relay](docs/terminal-history.md), and [synthetic integration tests](docs/synthetic-sync-tests.md). |

Use [the security policy](SECURITY.md) to report security issues privately. The original [backend plan](docs/web-sync-plan.md) and [portal plan](docs/web-ui-plan.md) are historical design notes.

## Build and release

GitHub Actions verifies Go modules, runs tests, and compiles the server on branch pushes, pull requests, and release tags. Branch and pull request checks also build the app and backup-worker images. Dependabot checks Go modules, GitHub Actions, Dockerfile images, and Docker Compose images weekly. Its pull requests run the same build checks.

Push a version tag such as `v1.2.3` to publish a GitHub release with the Linux x86-64 server and corresponding source archives, their SHA-256 checksums, the Reacher Link agent binaries, the three OCI image digests, and CycloneDX SBOMs for the binaries and images. The workflow also pushes the corresponding images to GHCR. The latest published stable release also updates `:latest` for all three images. Prerelease tags such as `v1.2.3-dev.1` or `v1.2.3-rc.1` update `:edge`. Both images also have a `:nightly` tag built from changed `main` commits at 03:17 Prague time. Only the most recent nightly version of each image is retained.

- App image `ghcr.io/rsipka/reachercm-sync:v1.2.3`
- Backup worker image `ghcr.io/rsipka/reachercm-sync-backup:v1.2.3`
- Reacher Link agent image `ghcr.io/rsipka/reachercm-link-agent:v1.2.3`, plus `reacherlink` binaries and `reacher-link-agent` .deb/.rpm packages for Linux x86-64 and arm64 as release assets; with the `APT_GPG_PRIVATE_KEY` and `APT_GPG_PASSPHRASE` secrets set, also signed apt and dnf repositories that `pages.yml` publishes on GitHub Pages (see [Reacher Link](docs/reacher-link.md#install-from-the-package-repository))

GitHub repository visibility and GHCR package visibility are configured separately. See the [public release runbook](docs/public-release.md) for publishing and contribution settings, and [reproduce a published build](docs/public-release.md#reproduce-a-published-build) to verify its checksums and image digests. The [installation guide](docs/self-hosting.md#install-from-ghcr) covers authenticated pulls when the packages are private.

### Use your own GitHub Actions runner

GitHub-hosted runners are the default. For a trusted private repository that needs a dedicated runner, register a Linux x86-64 runner with the custom label `reachercm-sync`. It needs Docker with Buildx, GitHub CLI (`gh`), jq, Skopeo, rpmbuild, createrepo_c and apt-ftparchive on its PATH, access to the Docker daemon, and outbound access to GitHub, Go modules, Docker Hub, and GHCR.

Set the repository variable `SELF_HOSTED_RUNNER` to `true` under **Settings → Secrets and variables → Actions → Variables** to use that runner for pushes to `main` and release tags. Pull requests and feature branches use GitHub-hosted runners. Public repository jobs always use GitHub-hosted runners.

## License

Copyright (c) 2026 Radek Sipka.

Reacher CM Sync is licensed under the [GNU Affero General Public License, version 3](LICENSE) (`AGPL-3.0-only`). The [portal icon notice](internal/portal/static/reachercm-icon.LICENSE.txt) records the icon's MIT license and attribution. Release downloads include corresponding source and notices. Both images include the Sync notices under `/licenses`, and the portal links to the running build’s source.

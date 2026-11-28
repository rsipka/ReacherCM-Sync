# Reacher CM Sync

A self-hosted account portal and sync service for Reacher CM. The initial build supports local accounts, first-run setup, invitations, password recovery, browser sessions, and a device management portal.

See the [Compose quickstart](docs/self-hosting.md#install-from-ghcr) to install published images and [serve the portal over HTTPS](docs/self-hosting.md#serve-over-https). The server exposes [desktop and mobile device enrollment and revocation endpoints](docs/device-enrollment.md). Approved devices can use the [portable preferences API](docs/preferences-api.md). The [encrypted personal vault bundle API](docs/vault-bundles.md) supports conditional upload and download. The [organizations and shared vaults guide](docs/organizations.md) covers invitations, encrypted vault sharing, audit history, and the portal vault inventory. The account portal supports [passkey sign-in](docs/self-hosting.md#sign-in-with-a-passkey) and [two-factor authentication](docs/self-hosting.md#portal-two-factor-authentication). Server administrators can configure registration, OpenID Connect sign-in, and SMTP in [Settings](docs/self-hosting.md#server-settings). The Compose backup worker supports [scheduled and on-demand PostgreSQL backups](docs/self-hosting.md#back-up-and-restore).

Read the [web sync backend plan](docs/web-sync-plan.md) for the architecture, API, and milestones.

Users can add an optional email address during registration or edit it in the portal under **Account**. Remove it by clearing the field and saving. The address is stored in the server database and shown on the user's Account page. Usernames still identify accounts for sign-in and organization invitations. Password recovery uses operator-issued reset links.

Read the [web UI plan](docs/web-ui-plan.md) for the account portal, device enrollment, and browser session roadmap.

## Build and release

GitHub Actions verifies Go modules, runs tests, and compiles the server on branch pushes, pull requests, and release tags. Branch and pull request checks also build the app and backup-worker images. Dependabot checks Go modules, GitHub Actions, Dockerfile images, and Docker Compose images weekly. Its pull requests run the same build checks.

Push a version tag such as `v1.2.3` to publish a GitHub release with the Linux x86-64 server archive and its SHA-256 checksum. The workflow also pushes the corresponding images to GHCR. Every prerelease tag, such as `v1.2.3-dev.1` or `v1.2.3-rc.1`, also updates `:edge` for both images.

- App image `ghcr.io/rsipka/reachercm-sync:v1.2.3`
- Backup worker image `ghcr.io/rsipka/reachercm-sync-backup:v1.2.3`

### Use your own GitHub Actions runner

Register a Linux x86-64 runner for this repository with the custom label `reachercm-sync`. The runner needs Docker and GitHub CLI (`gh`) on its PATH, access to the Docker daemon, and outbound access to GitHub, Go modules, Docker Hub, and GHCR.

Set the repository variable `SELF_HOSTED_RUNNER` to `true` under **Settings → Secrets and variables → Actions → Variables** to use that runner for pushes to `main` and release tags. GitHub-hosted runners handle pull requests and feature branches. When the variable is unset or `false`, all jobs use GitHub-hosted runners.

## License

Copyright (c) 2026 Radek Sipka.

Reacher CM Sync is licensed under the [GNU Affero General Public License, version 3](LICENSE) (`AGPL-3.0-only`).

Use the [synthetic sync tests](docs/synthetic-sync-tests.md) to exercise organization permissions and three desktop clients against PostgreSQL.

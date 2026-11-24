# Reacher CM Sync

A self-hosted account portal and sync service for Reacher CM. The initial build supports local accounts, first-run setup, invitations, password recovery, browser sessions, and a device management portal.

See the [Compose quickstart](docs/self-hosting.md) to run the current build. The server exposes [desktop and mobile device enrollment and revocation endpoints](docs/device-enrollment.md). Approved devices can use the [portable preferences API](docs/preferences-api.md). The [encrypted personal vault bundle API](docs/vault-bundles.md) supports conditional upload and download. The [organizations and shared vaults guide](docs/organizations.md) covers invitations, encrypted vault sharing, audit history, and the portal vault inventory. Upcoming milestones cover OIDC and browser access to saved hosts.

Read the [web sync backend plan](docs/web-sync-plan.md) for the architecture, API, and milestones.

Read the [web UI plan](docs/web-ui-plan.md) for the account portal, device enrollment, and browser session roadmap.

## License

Copyright (c) 2026 Radek Sipka.

Reacher CM Sync is licensed under the [GNU Affero General Public License, version 3](LICENSE) (`AGPL-3.0-only`).

Use the [synthetic sync tests](docs/synthetic-sync-tests.md) to exercise organization permissions and three desktop clients against PostgreSQL.

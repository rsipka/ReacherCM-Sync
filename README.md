# Reacher CM Sync

A self-hosted account portal and sync service for Reacher CM. The initial build supports local accounts, first-run setup, invitations, password recovery, browser sessions, and a device management portal.

See the [Compose quickstart](docs/self-hosting.md) to run the current build. The server exposes [desktop and mobile device enrollment and revocation endpoints](docs/device-enrollment.md). Approved devices can use the [portable preferences API](docs/preferences-api.md). The [encrypted personal vault bundle API](docs/vault-bundles.md) supports conditional upload and download. The [organizations and shared vaults guide](docs/organizations.md) covers invitations, encrypted vault sharing, audit history, and the portal vault inventory. The account portal supports [passkey sign-in](docs/self-hosting.md#sign-in-with-a-passkey). Server administrators can configure registration, OpenID Connect sign-in, and SMTP in [Settings](docs/self-hosting.md#server-settings). The Compose backup worker supports [scheduled and on-demand PostgreSQL backups](docs/self-hosting.md#back-up-and-restore).

Read the [web sync backend plan](docs/web-sync-plan.md) for the architecture, API, and milestones.

Users can add an optional email address during registration or edit it in the portal under **Account**. Remove it by clearing the field and saving. The address is stored in the server database and shown on the user's Account page. Usernames still identify accounts for sign-in and organization invitations. Password recovery uses operator-issued reset links.

Read the [web UI plan](docs/web-ui-plan.md) for the account portal, device enrollment, and browser session roadmap.

## License

Copyright (c) 2026 Radek Sipka.

Reacher CM Sync is licensed under the [GNU Affero General Public License, version 3](LICENSE) (`AGPL-3.0-only`).

Use the [synthetic sync tests](docs/synthetic-sync-tests.md) to exercise organization permissions and three desktop clients against PostgreSQL.

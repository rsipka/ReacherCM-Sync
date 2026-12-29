# Reacher CM Sync

Reacher CM Sync is the self-hosted account portal and sync server for [Reacher CM](https://github.com/rsipka/ReacherCM). It enrolls installations, syncs app preferences and terminal history, and stores encrypted personal and organization vaults. The portal manages accounts, device access, vault grants, and restore requests. Reacher CM opens and edits the encrypted vaults. Optional parts: the [Reacher Link](docs/reacher-link.md) hub, which lets the apps reach private networks through small agents, and the Reacher CM [web app](docs/web-app.md) (beta).

## Documentation

| Who | Read |
| --- | --- |
| Server operators | [Self-hosting](docs/self-hosting.md): install, choose the parts, upgrade, accounts and administration, settings, backups. [Reverse proxy, HTTPS and WAF](docs/reverse-proxy.md). [Reacher Link](docs/reacher-link.md) hub and the [Reacher Link agent setup](docs/link-agent-setup.md) guide. [Web app](docs/web-app.md) service. |
| Reacher CM users | The app's [Sync guide](https://github.com/rsipka/ReacherCM/blob/main/docs/sync.md): signing in, adding devices, organization vaults, restoring and recovering. |
| App and client developers | [API](docs/api.md) and the [OpenAPI 3.1 contract](docs/openapi.yaml). |
| Contributors and the maintainer | [Development and releases](docs/development.md). Dated review reports such as [code review 2026-12-14](docs/code-review-2026-12-14.md) record findings and their fixes. |

Report security issues privately as described in the [security policy](SECURITY.md).

## What the server can see

Reacher CM encrypts vault records on the device before upload. A Sync account authorizes access to server data; the account password and the vault's encryption identity are separate.

| Data | What the Sync server can see |
| --- | --- |
| Vaults | Encrypted records and wrapped key material. The bundle header exposes metadata such as the vault name, ID, creator's identity ID, and creation time. The portal can also store a vault label and track revisions, device receipts, and upload times. |
| Organizations and devices | Account and device metadata, organization and grant relationships, roles, audit events, and records of device access. |
| Organization messages | Their full text, last day and author, and which accounts have seen them. They are not end-to-end encrypted. |
| App preferences | Account values synced to the server and eligible local values a device explicitly shares. The portal displays those values. |
| Terminal history relay | Encrypted history records and routing metadata, including grouping, order, size, and deletion status. The relay is scoped to the account's personal vault. |
| Reacher Link | Agents, their rules and who may use them, and for each connection the account, agent, target host and port (kept in the audit log). The connection itself is TLS between the app and the agent; the hub only passes encrypted bytes. |
| Web app | The same as for any other device. Vaults are opened inside the browser; the server never gets the master password or vault keys. |

Organization names and usernames are visible too. Server backups do not replace a user's own vault recovery material or a full app backup.

## License

Copyright (c) 2026 Radek Sipka.

Reacher CM Sync is licensed under the [GNU Affero General Public License, version 3](LICENSE) (`AGPL-3.0-only`). The [portal icon notice](internal/portal/static/reachercm-icon.LICENSE.txt) records the icon's MIT license and attribution. Release downloads include corresponding source and notices. The images include the Sync notices under `/licenses`, and the portal links to the running build’s source.

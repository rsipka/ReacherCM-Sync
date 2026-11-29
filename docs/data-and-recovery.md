# Data visibility and recovery

A Sync account authorizes access to server data. Reacher CM encrypts vault records on the device. The account password and the vault's encryption identity serve different purposes.

| Data | What the Sync server can see |
| --- | --- |
| Vaults | Encrypted records and wrapped key material. The bundle header exposes metadata such as the vault name, ID, creator's identity ID, and creation time. The portal can also store a vault label and track revisions, device receipts, and upload times. |
| Organizations and devices | Account and device metadata, organization and grant relationships, roles, audit events, and records of device access. |
| App preferences | Account values synced to the server and eligible local values a device explicitly shares. The portal displays those values. |
| Terminal history relay | Encrypted history records and routing metadata, including grouping, order, size, and deletion status. The relay is scoped to the account's personal vault. |

See [organization vaults](organizations.md#data-visible-to-a-server-operator), the [preferences API](preferences-api.md#portal-and-device-reports), and the [terminal history relay](terminal-history.md).

## Choose the recovery procedure

| Situation | Recovery procedure |
| --- | --- |
| You lost access to your account | Ask the server operator for an [account reset](self-hosting.md#invite-or-recover-an-account). This restores account access. To open an existing encrypted vault on a fresh device, you also need a trusted installation or vault recovery material. |
| You are replacing a phone or computer | Use [device approval](device-enrollment.md) or a [vault link](vault-bundles.md#link-a-second-desktop) from a device that already opens the intended vault. A vault backup key can recover access to existing vault files after keychain loss. An encrypted full app backup provides a portable copy of the data. Keep both types of recovery material somewhere separate from the device. |
| The contents of one vault need to go back to an earlier revision | Request a [personal](vault-bundles.md#restore-a-personal-vault-snapshot) or [shared](organizations.md#restore-a-shared-vault-snapshot) vault restore in the portal, then approve it on a device that can open the vault. The confirmed restore publishes a new active vault revision. |
| The Sync installation or database is lost | Follow the [server restore runbook](self-hosting.md#restore-an-archive) with the PostgreSQL dump, deployment configuration, settings key, and any retained backup archive files. A database restore rewinds account, device, access, and vault state to the dump's point in time. It can also rewind the terminal history relay. Compatible clients replay pages when their stored cursor diverges. |

Vault snapshots apply to the selected vault bundle. The terminal history relay has its own stream and is recovered through PostgreSQL. Server backups do not replace the user's vault recovery material or a full client-side export.

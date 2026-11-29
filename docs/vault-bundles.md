# Encrypted personal vault bundles

Reacher CM encrypts the vault records on the device. The server stores the resulting bundle
as opaque bytes in PostgreSQL. A bundle includes the existing format's authenticated header
and wrapped key material. Account credentials authorize storage access. The bundle header is readable by the server. A trusted device can share the vault identity by a private link or through encrypted [vault approval](device-enrollment.md#sign-in-from-a-phone-or-tablet). See [what the server can see](data-and-recovery.md).

The current service stores one personal vault per account. These endpoints require a bearer
access token from an enrolled device.

| Method | Route | Result |
| --- | --- | --- |
| GET | `/api/v1/vaults` | Return `{"vault_ids":[]}` or a list containing the personal vault's UUID. |
| GET | `/api/v1/vaults/{id}/bundle` | Return bytes and a strong ETag. An absent vault returns `404`. A matching `If-None-Match` returns `304`. |
| PUT | `/api/v1/vaults/{id}/bundle` | Create with `If-None-Match: *` or replace with the current strong ETag in `If-Match`. Success returns `204` and the new ETag. |

Send the original bundle bytes as `application/octet-stream`. A missing precondition returns
`428`. A stale precondition returns `412`, so the client can download and merge before retrying.
If the account already has a different personal vault, creation returns `409`. A revoked
installation receives `401`.

The default bundle limit is 16 MiB. Set `VAULT_MAX_BYTES` in the Compose environment to raise
it up to 64 MiB. Requests above the configured size return `413`. When using a TLS reverse
proxy, its request limit also needs to accommodate the configured bundle size. PostgreSQL
backups include the stored bundles.

## Link a second desktop

On the source device, unlock the vault and sign in under **Settings → Sync**. Under **Vaults → Change location → Reacher CM account**, choose **Use this server for vault sync** and confirm. If the personal vault already syncs,
finish syncing the old location before moving it. Keep a backup and move the other devices
to the new server before editing data on them.

Export the link from **Settings → Sync → Advanced → This device → Link another device**. Protect the link like a vault backup key. On the second desktop, sign in to the same server account, paste the link into that section, and confirm. The client verifies it can decrypt the bundle before changing the local identity. When linking archives a previous local vault, use **Settings → Backup → Keys and restore → Restore the previous local vault** to reopen it.

## Restore a personal vault snapshot

The portal keeps the last ten replaced encrypted revisions and the last three
**Before restore** snapshots for each personal vault. History starts with the
first change accepted by a server with snapshot support. See [server and client compatibility](compatibility.md).

Open **Vaults → Manage vault → Vault history**, select a snapshot, and review
its revision before choosing **Request restore**. This pauses uploads so
the active revision stays available. You can cancel the pending request on
the same page.

On an unlocked installation, open **Settings → Sync → Vaults** and
choose **Review portal restore**. Confirm the matching snapshot revision.
Reacher CM decrypts the snapshot locally and publishes the selected records as
a fresh encrypted revision. The server saves the active bundle as **Before
restore** in the same transaction as the switch. Restore that snapshot through
the same workflow to undo the change.

Update your syncing devices before restoring. Older clients pause sync for
a restored vault until upgraded. Updated clients keep conflicting unsynced edits
as copies and sync pending additions and deletions. The server never opens the encrypted records. The [terminal history relay](terminal-history.md) has its own stream.

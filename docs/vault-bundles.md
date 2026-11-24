# Encrypted personal vault bundles

Reacher CM encrypts the vault records on the device. The server stores the resulting bundle
as opaque bytes in PostgreSQL. A bundle includes the existing format's authenticated header
and wrapped key material. The account credentials authorize storage access. Vault identity
material is transferred directly between the user's devices.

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

## Use a second desktop

On the source device, unlock the vault and sign in to the server under **Settings → Account**.
Choose **Use this server for vault sync** and confirm. If the personal vault already syncs,
finish syncing the old location before moving it. Keep a backup and move the other devices
to the new server before editing data on them.

Export the link from the device-link section of **Settings → Sync & Backup**. Share it directly
with your other device and protect it like a vault backup key. On the second desktop, sign in
to the same server account, paste the link into the device-link section, and confirm. The
client checks it can decrypt the bundle before changing the local identity. It keeps a copy
of the previous identity file in the local app data folder.

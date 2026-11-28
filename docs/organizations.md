# Organizations and shared vaults

One Reacher CM Sync instance can host multiple accounts and organizations. A user can belong to more than one organization. Each user's personal sync stays scoped to their account.

## Invite members and share a vault

1. In the web portal, open **Organizations** and create an organization. Owners and admins can generate an invitation for a specific username. Send the invite link directly to that person. The one-time link expires after 24 hours. An invite can also register a new local account with that username when public registration is closed.
2. Each member signs in to the same server in Reacher CM desktop under **Settings → Account**. Open **Organization vaults**, select the organization and create a vault.
3. Ask the recipient for their vault public key from **Settings → Sync & Backup** and verify it with them over a trusted channel. Under **Manage access**, enter their server username and public key, then choose **Viewer** or **Editor**. The recipient can now open the vault from **Organization vaults**. Their desktop needs the vault identity that owns the corresponding private key.
4. A vault owner can revoke a grant or transfer ownership with the recipient's public key. Direct revocation replaces the vault key and bundle in the same operation that removes access. After transfer, the new owner uses **Finish key rotation** to resume uploads.
5. An organization owner or admin can remove a member and their grants together. Any vaults that member owns must be transferred first. Removing the member takes effect immediately, and uploads to affected vaults pause until each vault owner chooses **Finish key rotation** in the desktop app.

Organization membership alone grants no vault access. Vault owners manage grants, editors can change vault contents, and viewers can download and read the vault. The web portal manages organization membership. The desktop unlocks and edits vault contents.

## Data visible to a server operator

Vault contents are encrypted by the desktop. The server stores the encrypted bundle and a separate wrapped vault key for each recipient. As with personal vault sync, the bundle header is readable and includes the vault name, ID, creator's vault identity ID, creation time, and cryptographic metadata. The server also sees organization names, usernames, roles, and access relationships.

Ordinary revocation leaves downloaded copies on the device. When revoking a grant from **Vaults → Manage vault**, the owner can also request deletion of that specific local copy. An updated desktop acts on the request after a successful policy check with its vault identity unlocked, and only if **Settings → Sync → Allow managed vault removal** is enabled for that account on that installation. Deletion includes unsynced edits to that copy. Regranting access cancels the queued instruction and creates a new grant. Offline clients, backups, and exports may retain data. A completed rotation replaces the key, re-encrypts the bundle and individual records, and wraps the new key for the remaining members. Their updated desktops adopt it on the next sync and preserve pending local edits. Any account that loses access during transfer is excluded when the new owner generates the replacement key.

If a remaining grant was created before this feature, the vault owner must verify and save that member's public key again before rotating. Upgrade the sync server and desktop clients to use this feature. Older clients cannot sync a vault once its key has rotated.

## Vault sync status

Open **Vaults** in the portal to see which encrypted vaults the server holds for your account. It lists your personal vault and shared vaults you own or have a grant for, with the last accepted upload time and any key rotation pause. An organization role alone does not show its vaults.

The page shows vault names from the bundle header and falls back to the vault ID for older uploads. Bundles stored before the status upgrade have an unknown upload time until the next upload or rotation. The timestamp reports server receipt.

Select **Manage vault** or **View device status** on a vault to see the active devices signed in to your account. **Up to date** means a device reported applying the current revision. **Behind** means its last report was for an earlier revision. **No report yet** means the server has received no confirmation for that device and vault. Update the app and let it sync to populate this view. Organization members and admins see their own devices, and revoked devices no longer appear.

## Restore a shared vault snapshot

A vault owner can open **Vaults → Manage vault → Vault history** for a shared vault. The server retains the ten most recent replaced encrypted revisions and up to three **Before restore** snapshots. Choose a snapshot and confirm the request in the portal, then use **Review portal restore** beside that shared vault in **Settings → Sync & Backup → Sync status** on an unlocked installation.

The owner’s device re-encrypts the restored contents with the current vault key. The server saves the active revision and publishes the restore atomically, preserving the current grants. Restored contents are visible to everyone who currently has vault access. A pending restore pauses uploads and is cancelled automatically when grants, ownership, or the key change. Requests, cancellations by the owner, and completed restores appear in the organization audit log.

Snapshots sealed with a previous vault key remain visible in history. Restore is available for snapshots sealed with the current key. Update syncing installations before restoring. Devices that support restore preserve conflicting unsynced edits as copies.

## Audit log

Organization owners and admins can open **Audit log** from the organization's page. It lists successful organization creation, invitations and joins, member role changes and removals, vault creation and grant changes, ownership transfers, revocations, and key rotations. Each entry shows when the action occurred, who performed it, and the affected username or vault ID when applicable.

The server writes events in the same transaction as the action and starts recording them after this upgrade. Failed attempts and earlier actions do not appear. Vault contents, pairing and invitation secrets, access tokens, and cryptographic keys are excluded. The audit history is stored in the server database.

## Device API

Use a device access token with `Authorization: Bearer <token>`. Organization and vault IDs are UUIDs.

| Method | Route | Result |
| --- | --- | --- |
| GET | `/api/v1/organizations` | Caller's organizations |
| GET | `/api/v1/organizations/{org}/vaults` | Vaults accessible to the caller, with their role and their own wrapped key if present |
| GET | `/api/v1/organizations/{org}/vaults/{id}/bundle` | Vault bytes and ETag |
| PUT | `/api/v1/organizations/{org}/vaults/{id}/bundle` | Create a vault and upload its first bundle atomically with `If-None-Match: *`, or update it with `If-Match: <etag>` |
| POST | `/api/v1/organizations/{org}/vaults/{id}/applied` | Report that this device applied the current vault revision |
| GET | `/api/v1/organizations/{org}/vaults/{id}/members` | Vault owner's grant list, without wrapped keys |
| PUT | `/api/v1/organizations/{org}/vaults/{id}/members/{username}` | Grant viewer or editor access or transfer ownership |
| GET | `/api/v1/organizations/{org}/vaults/{id}/rotation` | Owner-only bundle revision, key and grant versions, rotation status, and recipient proofs |
| PUT | `/api/v1/organizations/{org}/vaults/{id}/rotation` | Atomically replace the ciphertext and all key envelopes, and optionally revoke a grant |

An updated client sends an empty receipt request with `If-Match: <etag>` after verifying and applying the bundle locally. For a personal vault, use `POST /api/v1/vaults/{id}/applied`. A successful receipt returns `204`. If a newer revision is already available, the receipt returns `412` and the last accepted report stays intact. Bundle uploads and downloads do not create receipts.

Bundle requests use the same size limits and preconditions as [personal vault bundles](vault-bundles.md). To grant access, send JSON with `role` set to `viewer`, `editor`, or `owner` and `wrapped_key` set to the Base64-encoded client key envelope. Include `key_epoch` from the vault listing and the desktop's `recipient_proof` for viewer and editor grants. Normal uploads send the current epoch in `X-Reacher-Vault-Key-Epoch`.

A rotation upload uses `If-Match` with the revision from the rotation state. Its body is a four-byte big-endian JSON length, the JSON metadata, then the new bundle bytes. Metadata contains `key_epoch`, `acl_version`, `owner_key`, replacement `grants` keyed by username, and either `revoke` set to the removed user's username or `complete: true` for a pending rotation. If the revision, key epoch, or grants have changed, the whole request fails and can be retried from the latest state.

Vault owners can set a portal label and review shared access on the vault detail page. Removing a shared grant takes effect immediately and pauses uploads until the owner completes key rotation in Reacher CM.

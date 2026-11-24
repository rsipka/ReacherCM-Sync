# Organizations and shared vaults

One Reacher CM Sync instance can host multiple accounts and organizations. A user can belong to more than one organization. Each user's personal sync stays scoped to their account.

## Invite members and share a vault

1. In the web portal, open **Organizations** and create an organization. Owners and admins can generate an invitation for a specific username. Send the invite link directly to that person. The one-time link expires after 24 hours. An invite can also register a new local account with that username when public registration is closed.
2. Each member signs in to the same server in Reacher CM desktop under **Settings → Account**. Open **Organization vaults**, select the organization and create a vault.
3. Ask the recipient for their vault public key from **Settings → Sync & Backup** and verify it with them over a trusted channel. Under **Manage access**, enter their server username and public key, then choose **Viewer** or **Editor**. The recipient can now open the vault from **Organization vaults**. Their desktop needs the vault identity that owns the corresponding private key.
4. A vault owner can revoke a grant or transfer ownership with the recipient's public key. Transfer removes the former owner's server access. An organization owner or admin can remove a member and their grants together. Any vaults that member owns must be transferred first.

Organization membership alone grants no vault access. Vault owners manage grants, editors can change vault contents, and viewers can download and read the vault. The web portal manages organization membership. The desktop unlocks and edits vault contents.

## Data visible to a server operator

Vault contents are encrypted by the desktop. The server stores the encrypted bundle and a separate wrapped vault key for each recipient. As with personal vault sync, the bundle header is readable and includes the vault name, ID, creator's vault identity ID, creation time, and cryptographic metadata. The server also sees organization names, usernames, roles, and access relationships.

Revoking access stops future reads and writes on this server. Members can retain previously downloaded data, and the vault key is not rotated by revocation.

## Device API

Use a device access token with `Authorization: Bearer <token>`. Organization and vault IDs are UUIDs.

| Method | Route | Result |
| --- | --- | --- |
| GET | `/api/v1/organizations` | Caller's organizations |
| GET | `/api/v1/organizations/{org}/vaults` | Vaults accessible to the caller, with their role and their own wrapped key if present |
| GET | `/api/v1/organizations/{org}/vaults/{id}/bundle` | Vault bytes and ETag |
| PUT | `/api/v1/organizations/{org}/vaults/{id}/bundle` | Create a vault and upload its first bundle atomically with `If-None-Match: *`, or update it with `If-Match: <etag>` |
| GET | `/api/v1/organizations/{org}/vaults/{id}/members` | Vault owner's grant list, without wrapped keys |
| PUT | `/api/v1/organizations/{org}/vaults/{id}/members/{username}` | Grant viewer or editor access or transfer ownership |
| DELETE | `/api/v1/organizations/{org}/vaults/{id}/members/{username}` | Revoke a grant |

Bundle requests use the same size limits and preconditions as [personal vault bundles](vault-bundles.md). To grant access, send JSON with `role` set to `viewer`, `editor`, or `owner` and `wrapped_key` set to the Base64-encoded client key envelope.

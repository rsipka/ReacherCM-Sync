# Sync API

For app and client developers. The [OpenAPI 3.1 contract](openapi.yaml) lists every route, credential, request and response schema and revision header; this page explains the flows around them. Browser actions use the portal session (cookie plus `X-CSRF-Token` on writes); native apps use device-scoped bearer tokens. The server resolves the account from the credential for every request.

## Server version and features

`GET /api/v1/me` returns the account, the device ID and a `server` field with the build's `version`, `commit` and `features`. Apps compare `features` with what they use and warn in **Settings → Sync** when the server is older. The list only grows: `preferences`, `device_preferences`, `personal_vaults`, `organization_vaults`, `key_rotation`, `vault_restore`, `applied_reports`, `managed_vault_removal`, `vault_device_links`, `mobile_sign_in`, `terminal_history`, `sync_events`, `vault_link_reasons`, `reacher_link`, `web_app`, `organization_messages` (see `internal/portal/server_info.go`). When adding a feature an app relies on, append its name there and in the app.

## Change hints

With `sync_events`, `GET /api/v1/events` is an authenticated Server-Sent Events stream of "check for changes" hints. It starts with `event: ready` (run a full catch-up), sends a `: keepalive` comment every 20 seconds and sets `X-Accel-Buffering: no`. Each `event: sync` carries space-separated names: `preferences`, `personal_vaults`, `organization_vaults`, `organization_vault:<org>/<vault>` (only to accounts that may still read that vault), `terminal_history`, `device_links` (a new vault approval request) or `reauth`. Hints never carry content; the app syncs through the normal APIs, keeps scheduled checks as a fallback and catches up after reconnecting. Proxy settings are in [Reverse proxy, HTTPS and WAF](reverse-proxy.md#stream-sync-change-hints-through-a-proxy).

## Desktop sign-in

Integrate a desktop client using
the public client ID `reachercm-desktop`. The app generates an independent random state and
PKCE verifier for each attempt and listens only on an ephemeral loopback port while signing in.

1. Open the system browser at `GET /oauth/authorize` with `client_id`, `response_type=code`,
   `redirect_uri`, `state`, `code_challenge`, `code_challenge_method=S256`, `device_name`, and
   `platform` (`Linux`, `macOS`, or `Windows`). Use
   `http://127.0.0.1:<port>/oauth/callback` or the IPv6 equivalent. Use an HTTPS origin for
   the server outside loopback development.
2. The browser signs in if needed and shows the instance, account, and reported device details.
   On approval, it redirects with `code` and `state`. Denial returns `error=access_denied`
   and `state`. The app checks state before exchanging the code.
3. Post a form to `/oauth/token` with `client_id`, `grant_type=authorization_code`, `code`,
   the identical `redirect_uri`, and `code_verifier`. The code expires after two minutes and
   works once. A successful response contains `access_token`, `token_type`, `expires_in`,
   `refresh_token`, and `device_id`.
4. Call `GET /api/v1/me` with the bearer access token to verify the account and device.
   Access tokens expire after 15 minutes. Keep them in memory and save the refresh token in the
   OS credential store. Use the server origin that issued the credentials for every request.
5. Refresh with a form POST to `/oauth/token` with `client_id`, `grant_type=refresh_token`, and
   `refresh_token`. Serialize refreshes and save the replacement before continuing. Each refresh
   token works once and expires after 30 days. Reuse of a spent token revokes the installation.
   An `invalid_grant` after refresh requires fresh browser sign-in.
6. To sign out, POST `client_id` and `token` to `/oauth/revoke` with the current refresh
   token, then remove local credentials. The endpoint also accepts an active access token and
   returns success for a token that is already revoked or expired.

The portal lists enrolled installations under **Devices**. Renaming updates the display name.
Removal immediately blocks further API access and token refresh for that installation. Its
local data stays on the device.

Portal sessions can also call `GET /api/v1/devices`, `PATCH /api/v1/devices/{id}` with a JSON
`label` field, or `DELETE /api/v1/devices/{id}`. The write requests require an
`X-CSRF-Token` header matching the current portal form token.

## Phone and tablet sign-in

Phones use the client ID `reachercm-mobile` with the redirect target `urn:reachercm:mobile`: the app opens `GET /oauth/authorize` in the browser with its own state and PKCE challenge, the user approves there, and the app polls `POST /oauth/mobile/redeem` with `state` and `code_verifier`. A pending approval returns `202` with `Retry-After: 3`, a denial `403`, success the same token response as desktop sign-in. Only the app that holds the verifier can redeem the approval. Refresh tokens are kept in the Android Keystore or the iOS keychain.

## Vault approval

A newly signed-in device (phone, computer or the web app) gets the vault identity from a device that already has it, through `/api/v1/vault-device-links` (feature `vault_device_links`; `vault_link_reasons` adds the reason a request can't be claimed, and `device_links` change hints announce new requests). The request expires after five minutes and is visible to devices in the same account.
The requesting device commits to its ephemeral key before the approving app publishes its key.
The clients derive a comparison code and a separate transfer key from the shared secret
and transcript. The server relays the authenticated ciphertext. The receiving app clears
the request after it saves the new vault identity.

## QR pairing

The portal's **Devices → Add device → Pair a phone or tablet** shows a QR (and a copyable code) for servers or phones without mobile browser sign-in.

Each QR expires in five minutes and can be claimed once. Starting another pairing replaces the existing request for that account. The phone generates a separate secret and uses it to redeem the approval once. The portal never places an access token, refresh token, or vault key in the QR. A password change discards pending pairings.

The native client sends form POSTs to `/api/v1/device-pairing/claim` with `secret`, `proof`, `device_name`, and `platform` (`Android` or `iOS`). The response contains the comparison `code`. Poll `/api/v1/device-pairing/redeem` with `secret` and `proof`. A pending approval or a temporarily busy server returns `202` with `Retry-After: 3`. Success returns the same device token response as desktop enrollment. A canceled, expired, or already used pairing returns `410`.

Both mobile redemption endpoints share a per-client polling limit. Requests above the limit return `429` with `Retry-After: 60`.

## Managed vault policy and token refresh

`GET /api/v1/device-vault-policy` accepts the installation's current, unused and unexpired refresh token as a bearer credential. It can return an explicit account suspension after ordinary API access has been revoked. It never issues tokens or returns vault data.

A successful response identifies the device and username, declares policy version 1, and reports `active`, `suspended`, or `revoked`. Only an active device receives explicit shared-vault removal instructions. Each instruction identifies the organization, vault, and original grant generation. Clients that did not record that grant generation keep their local copy. An unavailable endpoint, expired credential, or failed request conveys no policy change.

Updated clients persist a fresh random retry secret in the device keychain before each refresh. If a response is lost, the client can recover the same successor from an updated server while it is still active. Reuse of the old refresh token with a different secret still revokes the device. Deploy the server update first to enable recovery for updated clients.

## Personal vault bundles

Reacher CM encrypts the records on the device; the server stores the bundle as opaque bytes and can read only its header. One personal vault per account. These endpoints require a bearer
access token from an enrolled device. Snapshot restore (`/api/v1/vaults/{id}/restore`) is in the OpenAPI contract; the user steps are in the app's [Sync guide](https://github.com/rsipka/ReacherCM/blob/main/docs/sync.md#check-sync-and-recover-data).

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

## Organization messages

With `organization_messages`, owners and admins post messages in the portal and members' apps show them at start. Use a device access token.

| Method | Route | Result |
| --- | --- | --- |
| GET | `/api/v1/messages` | Current messages of all the caller's organizations, newest first, as `{"messages": [...], "next": "..."}`. `unseen=true` leaves out one-time messages the account has seen; `after=<next>` reads the next page |
| POST | `/api/v1/messages/{id}/seen` | Record that the caller's account has been shown the message (`204`, also when repeated; `404` when it is gone) |

Each message has `id`, `organization_id`, `organization_name`, `title`, `body` (plain text with `#` headings, `- ` lists and web links), `persistent`, `created_at`, `seen` and, unless it stays until removed, `until` (its last day, `YYYY-MM-DD`). A page has up to 50 messages. While an answer has `next`, there are more: request again with the same `unseen` and `after` set to it. At start, read all pages with `unseen=true`. Show a `persistent` message at every start and any other only while `seen` is false. `seen` follows the account across its devices. Compare `until` with the device's local date: the server keeps sending a message until that day has ended in every time zone.

## Organization vaults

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

Bundle requests use the same size limits and preconditions as [personal vault bundles](#personal-vault-bundles). To grant access, send JSON with `role` set to `viewer`, `editor`, or `owner` and `wrapped_key` set to the Base64-encoded client key envelope. Include `key_epoch` from the vault listing and the client's `recipient_proof` for viewer and editor grants. Normal uploads send the current epoch in `X-Reacher-Vault-Key-Epoch`.

A rotation upload uses `If-Match` with the revision from the rotation state. Its body is a four-byte big-endian JSON length, the JSON metadata, then the new bundle bytes. Metadata contains `key_epoch`, `acl_version`, `owner_key`, replacement `grants` keyed by username, and either `revoke` set to the removed user's username or `complete: true` for a pending rotation. If the revision, key epoch, or grants have changed, the whole request fails and can be retried from the latest state.

Vault owners can set a portal label and review shared access on the vault detail page. Removing a shared grant takes effect immediately and pauses uploads until the owner completes key rotation in Reacher CM.

## Preferences

Approved devices can read and update their account's preferences with a bearer access token.
The portal's session also grants access to the same account data. A portal PATCH requires its
usual `X-CSRF-Token` header. Account and device ownership come from the authorized session.

`GET /api/v1/preferences` returns a snapshot. An account starts at revision 0 with empty values.

```json
{"revision":1,"values":{"theme":"light","fontSize":"18"},"supported":["theme","fontSize"]}
```

The `supported` array advertises every key this server accepts. The example is
abbreviated. When the array is absent, the server supports the original keys
`theme`, `locale`, and `terminalCursorStyle`.

Send only fields the user changed in `PATCH /api/v1/preferences`.

```json
{"revision":1,"changes":{"locale":"cs","fontSize":"20","compactLayout":"true","theme":null}}
```

Enum and text values are sent as plain strings. Booleans, numbers, arrays,
objects, and null values inside preferences use JSON encoded into strings so
older clients can still read the whole snapshot. For example, `"mobileBarKeys":"null"`
selects the default keys. A bare JSON `null` in a patch removes the field's
account override. Unknown keys, device-only keys, and invalid values return `400`.
See the [catalog](../internal/portal/preference-catalog.json) for supported types
and limits. Keep that file in sync with the client catalog when changing it.

A successful PATCH returns the resulting snapshot. A stale revision returns `409` and the
current snapshot in the same format. Clients retry their outstanding field changes with the
current revision, so edits to different fields survive. The last accepted write to a field
wins. A PATCH that leaves the snapshot identical keeps the current revision. Revoked devices
receive `401` when they try to read or write preferences.

### Portal and device reports

The portal’s **Preferences** page shows the full application preference catalog.
Use the device picker to see a device’s last reported sync choices and shared
local values alongside the account values. The editor uses the same revisioned
account snapshot as the device API. The page can
retry a concurrent write to a different field and asks the user to review
when the field they are changing has changed.

An enrolled device can send `PUT /api/v1/device/preferences` with its bearer
access token. The token identifies the sender. A successful report returns
`204 No Content` and replaces that device's previous report.

```json
{
  "syncEnabled": true,
  "shareLocalValues": true,
  "modes": {"theme": "sync", "fontSize": "keep_local", "toastPosition": "device_only"},
  "localValues": {"fontSize": "18", "toastPosition": "top-left"}
}
```

The example is abbreviated. Updated devices report a mode for every catalog
entry. The other mode is `unavailable`. Only catalog entries with
`reportValue: true` can carry a local value. Values for settings that are
actively syncing are omitted. Device-only fields eligible for reporting
have a `deviceValueKind` for validation. Local values are off by default.
On opt-out, the device sends a replacement report with no local values.
The Preferences page shows the selected device's last-reported time. Reports from older apps
may be absent. Only the owner account can view a device's report in the portal.

## Terminal history relay

The relay is separate from personal and shared vault snapshots. A vault snapshot restore publishes a vault bundle revision and leaves the terminal history stream at its current state. A PostgreSQL restore can rewind that stream. See [server and app versions](self-hosting.md#server-and-app-versions).

The device API exposes `GET` and `POST` at `/api/v1/vaults/{id}/terminal-history`. A device bearer token grants access only to the personal vault under its enrolled account. See the [OpenAPI contract](openapi.yaml) for the request shapes.

The relay stores ciphertext and the opaque IDs needed to route records and group them by run. It can see the grouping, order, size, and deletion status of records. The client must authenticate those routing fields with the encrypted record before merging it. A run deletion removes its children's live ciphertext and retains a deletion marker to stop older clients from uploading the children again.

Read pages using the last cursor committed locally. A cursor contains a revision number and a random anchor. Send the revision as `after` and the anchor as `anchor` on reads. Start at revision zero with an empty anchor. Commit a page and its returned cursor together. Send that whole cursor with each write batch.

When a write returns a conflict, fetch and merge from the cursor already committed locally. A read conflict means the server can no longer verify the cursor, for example after a database restore or removal of the record at that revision. Reset the download cursor to zero and replay. The cursor in a conflict response describes the server head and must not be saved in place of reading the missed records.

A batch can contain up to 64 records, each with up to 32 KiB of ciphertext. Storage per account is capped at 256 MiB, including a fixed allowance for each record. Account and vault deletion cascade to the history stream. PostgreSQL backups include the encrypted records.

## Reacher Link

The [OpenAPI contract](openapi.yaml) describes the Reacher Link endpoints under the `Reacher Link` tag:

- `GET /api/v1/link/agents` lists the agents a device account may use and the hub URL.
- `POST /api/v1/link/passes` signs a pass for one agent and target.
- `POST /api/v1/link/enroll` and `GET /api/v1/link/agent` are used by the agent.

Clients connect to `{hub_url}/v1/connect` with `Authorization: Link-Pass <pass>`, or with the WebSocket subprotocols `reacher-link.v1` and `pass.<pass>` where headers can't be set. Inside the WebSocket they start TLS 1.3 with server name `reacher-link-agent` and ALPN `reacher-link/1`, check that the agent's certificate key equals `agent_public_key`, send `{"pass":"<pass>"}` followed by a newline and read one JSON line: `{"ok":true}` or `{"error":"<code>"}`. After `ok`, the stream carries the target connection.

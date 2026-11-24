# Reacher CM web sync backend plan

Start with a Docker Compose stack that serves a built-in account portal and a versioned sync API. The first usable slice lets someone create a local account, sign in from two Reacher CM installations, sync a few preferences, and revoke one installation from the portal. Then plug encrypted personal vault sync into the same service. Google, Apple, and other OIDC providers use the same account and device model.

## Stack and deployment

- Build a standalone Rust service in this repository using Axum, SQLx, and PostgreSQL, with a small same-origin portal rendered by the service. Keep the build independent of Tauri. Start with two Compose services, the app and Postgres. Local auth and sync run without a hosted identity service.
- Use Postgres for both the skeleton and deployment. It gives us one migration path and transactional updates for device revocation, token rotation, and concurrent sync writes. Revisit SQLite if a single-container install becomes a priority.
- Put the Compose file and example configuration at the repository root and self-hosting instructions in `docs/`. Configure the public HTTPS URL, trusted reverse proxy, registration mode, and optional identity providers. Ship a loopback-only development profile and a production example behind a TLS reverse proxy. Keep Postgres on the private Compose network, with a persistent volume and pinned image versions.
- Make readiness depend on the database and successful migrations. Document backups and restores for Postgres and deployment secrets. A backup contains account and device metadata, opted-in preferences, and vault data in its existing encrypted bundle format. The user's vault recovery material stays with the user. [Docker Compose startup order](https://docs.docker.com/compose/how-tos/startup-order/)

## Accounts and device management

- The portal has registration, sign-in, account settings, and a Devices page. Use local username and password with Argon2id password hashing. Default to invite-only registration after the operator creates the first account through a one-time local command. Let operators enable open registration. An operator can issue a one-time local account reset link in the initial release. Add email-based recovery when SMTP is configured.
- Add operator-configured OIDC providers via authorization code flow and validated issuer, signature, audience, expiry, state, and nonce. Identify a provider login by issuer and subject. Apply registration rules to first-time provider sign-ins. Linking a new identity requires recent authentication to the existing account and proof of control of the new identity. Matching email addresses alone do not grant access to an existing account. Give the portal its own opaque sessions in secure, HttpOnly cookies and protect state-changing browser requests against CSRF. [Google OpenID Connect](https://developers.google.com/identity/openid-connect/openid-connect)
- Test generic OIDC and Google first. Give Apple its own integration test for callback handling and client-secret rotation. Apple web sign-in requires a Services ID associated with an eligible app and registered web domains and return URLs, so it is opt-in per deployment. Check App Store guideline 4.8 before shipping third-party login in the iOS app. [Apple web sign-in setup](https://developer.apple.com/help/account/capabilities/configure-sign-in-with-apple-for-the-web) · [App Store Review Guidelines](https://developer.apple.com/app-store/review/guidelines/#login-services)
- In Reacher CM, add **Settings → Account** with server URL, sign in, sign out, preference sync, and a link to manage devices. Use the system browser with an authorization code and PKCE. Register the permitted redirect mechanisms per platform, using a desktop loopback callback and a mobile platform callback tested on iOS and Android. Reuse an OAuth library for the authorization server flow. Approve the new installation in the browser and exchange the one-time code in Rust. Bind the session to the server origin and account, keep access tokens in memory, and store rotating refresh tokens in OS secure storage. [OAuth for native apps](https://www.rfc-editor.org/rfc/rfc8252.html) · [OAuth security best practices](https://www.rfc-editor.org/rfc/rfc9700.html)
- Devices are Reacher CM installations. **Add device** opens instructions to sign in from the new installation. The portal lists the label, platform, enrollment date, and last successful contact, with controls to rename and remove a device. Removal revokes the device and its token family. Sync requests check active device status and derive account scope from the session. Serialize revocation with writes so a request using an already revoked device cannot commit an update. Native sign-out stops sync and clears local account tokens. Revocation stops subsequent server access. A device may still hold previously downloaded data and its local vault key.

## API and storage

Keep versioned JSON metadata routes and an opaque binary vault route. Publish an OpenAPI contract with the first server slice. Browser actions use the portal session. Native sync uses device-scoped bearer tokens. Resolve ownership on the server for every resource.

| Route | Behavior |
| --- | --- |
| `GET /oauth/authorize` | Start the browser approval flow and return a one-time authorization code to the native app. |
| `POST /oauth/token` | Exchange a code with PKCE or rotate the installation's refresh token. |
| `GET /api/v1/me` | Return the signed-in account and the native device ID when applicable. |
| `GET /api/v1/devices` | List the account's enrolled installations. |
| `PATCH /api/v1/devices/{id}` | Rename an installation from the portal. |
| `DELETE /api/v1/devices/{id}` | Revoke an installation from the portal. Repeating the request is safe. |
| `GET /api/v1/preferences` | Return the portable preferences and their revision. |
| `PATCH /api/v1/preferences` | Apply validated field changes or resets against an expected revision. |
| `GET /api/v1/vaults` | List opaque IDs of the account's synced personal vaults. |
| `GET /api/v1/vaults/{id}/bundle` | Return the bundle and a strong ETag, or `404` if absent. Support `If-None-Match` for unchanged reads. |
| `PUT /api/v1/vaults/{id}/bundle` | Create with `If-None-Match: *` or replace with `If-Match`. Return `412` on a stale precondition and `428` when a precondition is missing. |

Store accounts, local credentials, external identities, browser sessions, device enrollments and token families, account preferences, and account-owned vault bundles. Keep token digests and expiration and revocation state in the database. Serialize refreshes per installation in the app and rotate transactionally on the server. If a rotated token is lost in transit and the old one has been spent, prompt for browser sign-in again. Scope vault IDs to the authenticated account. Use a unique account-and-vault key for creation and an atomic conditional update for replacement. Apply configurable upload size and storage limits and exclude credentials, request bodies, and ciphertext from logs. [HTTP conditional requests](https://www.rfc-editor.org/rfc/rfc9110.html#name-conditional-requests) · [PostgreSQL locking clauses](https://www.postgresql.org/docs/current/sql-select.html#SQL-FOR-UPDATE-SHARE)

### Portable preferences

Keep local settings as the offline copy. Start with an opt-in allowlist such as locale, built-in theme IDs, and terminal cursor style. Store those values as versioned JSON readable by the server so the portal can eventually edit them. Keep machine paths, window state, shortcuts, security and biometric settings, history, and secrets outside the allowlist. Use the existing [settings parser](https://github.com/rsipka/ReacherCM/blob/main/src/lib/state/settings-store.ts) and [persistence layer](https://github.com/rsipka/ReacherCM/blob/main/src/lib/state/settings.svelte.ts) when applying remote fields.

If the server already has preferences, apply the saved fields on first opt-in. If the server is empty, seed it with the device's allowlisted values. Queue only changed fields while offline, with pending changes scoped to the account and server. On a stale write, fetch the latest revision and reapply only the queued edits. For the same field, the edit the server accepts last wins. Clear pending changes only after acknowledgment and preserve new edits made during a request. Test sign-out, switching accounts, and local-only fields.

### Encrypted personal vault sync

Add an authenticated HTTPS store beside the existing file stores. Map ETags to the store's existing revision contract and let `412` trigger the current read, merge, and retry loop. Reuse the vault bundle format, client-side conflict copies, offline editing, and deletion handling. Postgres stores opaque bytes containing the current format's readable header and wrapped keys, with the vault contents encrypted. Keep server-issued credentials in the app's account storage and fetch them on demand in Rust. [Store interface](https://github.com/rsipka/ReacherCM/blob/main/src-tauri/src/vault/sync_store.rs) · [Bundle format and merge](https://github.com/rsipka/ReacherCM/blob/main/src-tauri/src/vault/sync_bundle.rs) · [Vault sync engine](https://github.com/rsipka/ReacherCM/blob/main/src-tauri/src/vault/sync_engine.rs)

Account sign-in grants API access. Vault unlock still requires the existing vault identity and key material. For the first native vault slice, use a dedicated client-side export/import path based on the existing device-link flow, carrying the intended vault identity and IDs. Transfer it directly between user-controlled devices. Keep account tokens and unrelated sync credentials out of that export. Require explicit confirmation and a local backup before replacing an existing vault identity. A fresh install signs in, imports the vault identity, and then downloads and opens the bundle. Account password reset restores account access. Vault recovery requires the vault backup or recovery material. [Existing device-link export and import](https://github.com/rsipka/ReacherCM/blob/main/src-tauri/src/vault/manager_device_link.rs)

For existing users, make activation or migration explicit. The manager maps internal stores to one unified vault when personal sync is enabled. Use that mapping, preserve identity and record IDs, and verify the first upload and readback before switching the configured backend. Keep the old sync location available for rollback and tell the user which installations still need to switch. Shared vaults continue on their current backend. [Personal vault setup](https://github.com/rsipka/ReacherCM/blob/main/src-tauri/src/vault/manager.rs)

## Browser access to remote hosts

The account portal ships first. A later Web Reacher CM can reuse an account session and add browser-side vault unlock and a session list. The Tauri frontend calls native Rust commands for protocol connections, so a browser version needs a different transport. Start with a saved SSH target through an optional gateway on the target network. Scope each connection to an authorized saved target and enforce destination policy at the gateway. Keep any required SSH key use or decryption in the browser where feasible, and settle which component can see credentials and terminal traffic before choosing the protocol implementation. Evaluate RDP and VNC separately once SSH validates the approach. [Tauri SSH IPC](https://github.com/rsipka/ReacherCM/blob/main/src/lib/ipc/ssh.ts) · [WebSocket standard](https://websockets.spec.whatwg.org/)

## Implementation milestones

1. **Compose skeleton.** Create the standalone service, migrations, readiness endpoint, local registration and sign-in, portal shell, and device API. Use two test clients against a clean stack to prove enrollment and revocation, account isolation, and persistence across restart. Include bootstrap and backup instructions.
2. **Native sign-in and preferences.** Wire browser sign-in and secure token storage into Reacher CM, then enable opt-in preferences. Demonstrate two installations syncing online and after offline edits. Revoke one in the web portal and verify that its refresh and sync requests stop working while local use remains available.
3. **Personal vault sync.** Implement the conditional bundle API and HTTPS store, then prove fresh-device key setup, migration from an existing personal vault, concurrent edits, deletion, and safe retries. Verify that a server database export has no plaintext vault records or unwrapped vault keys.
4. **Provider support.** Ship generic OIDC and Google, then Apple on a deployment with the required registrations. Exercise account linking and recovery, including accounts that share an email across providers. This work can start once the account portal is in place.
5. **Browser SSH prototype.** Prove browser unlock and a single authorized saved SSH session through an optional gateway before committing to broader browser parity.

Review the server skeleton in this repository. Land native client integration through the Reacher CM fork's normal PR workflow and update the client changelog.

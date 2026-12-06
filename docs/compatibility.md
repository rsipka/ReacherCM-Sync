# Server and client compatibility

Start with the latest available Reacher CM app and Sync server releases. The table lists the earliest Git tags that contain the indicated implementation, where those tags exist. Check the release assets or use a source build if a tagged release has no download for your platform.

| Capability | Reacher CM Sync server | Reacher CM app |
| --- | --- | --- |
| Legacy mobile QR enrollment | `v0.1.0-dev.1` | Choose **Settings → Sync → Set up sync → Use pairing QR instead** in the current app. The QR enrolls the device in the account. |
| Mobile browser sign-in and trusted-device vault approval | `v0.1.0-dev.4` | `v26.11.1-dev.12` on iOS or Android. Approve access on an unlocked device that already opens the intended vault. [Enrollment](device-enrollment.md#sign-in-from-a-phone-or-tablet) |
| Authenticated organization vault key rotation | Rotation endpoints in `v0.1.0-dev.1` | `v26.11.1-dev.10` for owner-authenticated rotations. Upgrade all clients using the vault before rotating. [Organization vaults](organizations.md#invite-members-and-share-a-vault) |
| Personal or shared vault snapshot restore | `v0.1.0-dev.3` | `v26.11.1-dev.12`. Upgrade devices before you request a restore. Shared vault owners can restore snapshots sealed under the current key. [Restore options](data-and-recovery.md#choose-the-recovery-procedure) |
| Terminal history relay with restore-safe cursors | Server commit [`eb34172`](https://github.com/rsipka/ReacherCM-Sync/commit/eb34172) or a later build containing it | Requires a client that implements anchored history cursors. Check the app release notes for availability before depending on it. [Relay contract](terminal-history.md) |
| Faster sync through change hints | Advertises `sync_events` on `GET /api/v1/me`. | Clients that support change hints check for updates while the desktop app runs or the mobile app is open. Other clients and servers use scheduled checks. |

If mobile browser sign-in reports that the server needs an update, use the portal's [QR enrollment fallback](device-enrollment.md#pair-a-phone-or-tablet-from-an-older-server). QR enrollment and vault key transfer are separate steps. A green **Check connection** result verifies the account connection. The **Vaults** section in the app shows whether each vault has synced.

Signed-in apps read the server build and its feature list from `GET /api/v1/me` (the `server` field), and the preferences response lists the preference keys the server accepts. When the server lacks a feature the app uses, or is older than that field, **Settings → Sync** in the app says which sync features may not work until the server is updated. Unsupported preferences stay on the device instead of being rejected.

The server portal footer shows its running build and Git commit. Check that value when troubleshooting, especially if you deploy from `edge`. See [Upgrade and roll back](self-hosting.md#upgrade-and-roll-back) for deployments.

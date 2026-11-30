# Device enrollment

Open **Settings → Sync** in the Reacher CM app. On a computer, choose **Sign in**. On iOS or Android, choose **Set up sync**. Signing in enrolls the installation. Access to an existing encrypted vault also requires [vault approval or a vault link](data-and-recovery.md#choose-the-recovery-procedure).

## Desktop browser approval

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


## Sign in from a phone or tablet

Start in Reacher CM on iOS or Android and select **Settings → Sync → Set up sync → Continue in browser**. Sign in to the
portal, approve account access, and return to the app to finish. The browser approval
uses a mobile-specific authorization target and an app-generated PKCE challenge.
Only the requesting app can exchange the approval for installation tokens.

To grant vault access, open Reacher CM on an unlocked device that already has synced
vault access for that account. Open **Settings → Sync → Device approvals**, select the pending request, and compare the six digits on both devices before approving. The requesting device can also show a QR for another mobile app to find
the same request. Organization vaults can be linked independently of the personal vault.

The request expires after five minutes and is visible to devices in the same account.
The phone commits to its ephemeral key before the approving app publishes its key.
The clients derive a comparison code and a separate transfer key from the shared secret
and transcript. The server relays the authenticated ciphertext. The receiving app clears
the request after it saves the new vault identity.

## Pair a phone or tablet from an older server

Use a publicly trusted HTTPS origin reachable from the phone. In the web portal, sign in to the account and open **Devices → Add device → Pair a phone or tablet**. The portal renders the QR locally and provides a copyable pairing code if the phone cannot use its camera.

1. In Reacher CM on Android or iOS, open **Settings → Sync → Set up sync → Use pairing QR instead** and select **Scan pairing QR** or paste the pairing code. Check the displayed server, enter a device name, and select **Pair this device**.
2. In the portal, select **Check for phone**. Compare the six-digit verification code with the one shown on the phone and select **Approve device**.
3. The phone appears in **Devices** and can opt in to account preference sync. The QR enrolls the device in the account. Vault key transfer remains a separate workflow.

Each QR expires in five minutes and can be claimed once. Starting another pairing replaces the existing request for that account. The phone generates a separate secret and uses it to redeem the approval once. The portal never places an access token, refresh token, or vault key in the QR. A password change discards pending pairings.

The native client sends form POSTs to `/api/v1/device-pairing/claim` with `secret`, `proof`, `device_name`, and `platform` (`Android` or `iOS`). The response contains the comparison `code`. Poll `/api/v1/device-pairing/redeem` with `secret` and `proof`. A pending approval or a temporarily busy server returns `202` with `Retry-After: 3`. Success returns the same device token response as desktop enrollment. A canceled, expired, or already used pairing returns `410`.

Both mobile redemption endpoints share a per-client polling limit. Requests above the limit return `429` with `Retry-After: 60`.

## Managed vault policy

`GET /api/v1/device-vault-policy` accepts the installation's current, unused and unexpired refresh token as a bearer credential. It can return an explicit account suspension after ordinary API access has been revoked. It never issues tokens or returns vault data.

A successful response identifies the device and username, declares policy version 1, and reports `active`, `suspended`, or `revoked`. Only an active device receives explicit shared-vault removal instructions. Each instruction identifies the organization, vault, and original grant generation. Clients that did not record that grant generation keep their local copy. An unavailable endpoint, expired credential, or failed request conveys no policy change.

Updated clients persist a fresh random retry secret in the device keychain before each refresh. If a response is lost, the client can recover the same successor from an updated server while it is still active. Reuse of the old refresh token with a different secret still revokes the device. Deploy the server update first to enable recovery for updated clients.

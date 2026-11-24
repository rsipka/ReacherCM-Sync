# Desktop device enrollment

The portal supports desktop browser approval and device management. Integrate a desktop client using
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

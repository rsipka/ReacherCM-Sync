# Reacher CM Sync web UI plan

The first web UI is the account portal for a self-hosted Reacher CM Sync instance. A user can create or recover an account, approve a new Reacher CM installation, and see or revoke the installations that can sync. The first signed-in page is **Devices**. A later browser workspace adds access to saved remote hosts.

[Backend architecture and API](web-sync-plan.md)

## Screens and navigation

Use a shared signed-in header with the Reacher CM Sync wordmark, **Devices**, **Account**, and **Sign out**. Add **Preferences** when editing saved preferences is available. Show the instance hostname on sign-in and approval screens so users can recognize the server they are authorizing.

| Screen | Route | What the user can do |
| --- | --- | --- |
| First account setup | `/setup` | Enter the one-time operator-issued setup token and create the first account. |
| Sign in | `/sign-in` | Sign in with a local account. Show registration, recovery, and external provider options when enabled for this instance. |
| Create account | `/register` | Register on an open instance or redeem an invite on an invite-only instance. Preserve a pending device approval through this flow. |
| Reset password | `/reset-password` | Redeem a one-time recovery link and return to sign-in. Tell the user how to contact their instance operator if self-service recovery is unavailable. |
| Devices | `/devices` | See installation labels, platforms, enrollment dates, and last contact. Rename an installation or open its removal confirmation. |
| Add device | `/devices/add` | Copy the server URL and follow the steps to sign in from **Settings → Account** in the app. |
| Approve installation | `/oauth/authorize` | Review the target instance, account, app label, and platform. Approve or deny the pending request. |
| Account | `/account` | See the account name and sign-in methods. Change the local password if applicable. Manage linked providers once enabled. |
| Preferences | `/preferences` | In the follow-up, edit and reset the allowlisted fields the app can sync, such as locale, built-in theme, and terminal cursor style. |

Keep the portal compact. Use a regular table on wider screens and a stacked list on phones, with the same actions in both layouts. Use system light and dark mode, with Reacher CM's blue accent and accessible text and control contrast. Use text alongside status colors. Support narrow viewports, keyboard navigation, visible focus, and form errors associated with their inputs. [WCAG 2.2](https://www.w3.org/TR/WCAG22/)

## Account onboarding

Use the first-account setup and SMTP-optional invitation patterns from Emailcipator. From the Compose host, the operator generates a short-lived setup token, then enters it in the portal to create the first local account. Once that succeeds, the setup screen directs users to sign in. Standard sign-in starts with username and password, with provider buttons added as each integration becomes available.

For an invite-only instance, the operator can issue an invitation from the server and give it directly to the user. If SMTP is configured, offer email delivery. The user redeems the invitation and sets their own credentials. If the user started in the native app, return them to the pending approval after registration and sign-in. Handle invalid, expired, and already used invitations without exposing account existence. Keep the invitation and recovery credentials out of request URLs and logs by accepting them in form bodies. For a shareable link, put the credential in the URL fragment and submit it from the browser.

## Device enrollment and removal

1. In Reacher CM, the user enters the instance URL and selects **Sign in**. The app opens the system browser on the pending request. Returning users may already have a portal session.
2. After sign-in, show **Allow this installation to sync?** with the instance hostname, the signed-in account, and the installation's reported name and platform. Offer **Use another account** if needed. Summarize the requested access as sync for this installation. Approve or deny by submitting a form. This follows Emailcipator's review-and-confirm consent pattern.
3. On approval, return control to the app. It exchanges the one-time code and confirms enrollment. The next visit to **Devices** shows the new installation. Expired requests show **Start again in Reacher CM**. Denied requests return a clear cancellation state to the app.
4. In **Devices**, **Remove** opens a confirmation that names the installation and states the effect. Suggested copy is “This installation will lose access to this sync server. Data already downloaded stays on the installation.” Show success only after the server confirms revocation.

For an empty device list, lead with **Add device**. For an enrolled device without a recorded contact, display **No sync contact yet**. Display a timestamp when the server has one. A last-contact timestamp represents communication with the sync server. Use distinct recovery states for an expired browser session, expired invite, expired approval request, and temporary service error. Preserve safe form values when the user can retry.

## Web implementation

- Serve the portal and native sync API on the same origin. Use server-rendered `html/template`, CSS, and standard forms. Package static assets and templates with the server for Compose deployments. Use small JavaScript enhancements for copy buttons and confirmations, with a selectable URL and a confirmation page as fallbacks. [Go HTML templates](https://pkg.go.dev/html/template)
- Route portal form submissions and native API calls through the same account, device, and preference services. Portal forms authorize through the browser session and use CSRF protection. Native requests authorize through device-scoped tokens. After a successful form POST, redirect to a GET so refresh does not repeat the action.
- Render sign-in methods from instance configuration and keep local registration, invitation management, and bootstrap policy consistent with the backend plan. Add the provider buttons and account linking screens when the respective provider integration lands.
- Add web preference editing after native sync works. On a stale revision, keep the user's draft, fetch current values, and let the user review and retry changes to overlapping fields. Resetting a saved field removes the server override so the app can fall back to its local default.
- Keep portal sign-out and device revocation as distinct controls with separate effects. An expired portal session returns the user to sign-in and then to an allowed internal page. A revoked installation stays usable offline and needs fresh approval before it can sync again.

## Browser remote sessions

Add **Sessions** when the browser workspace can unlock the synced vault and load saved connection profiles. Prototype the flow **Unlock vault → choose a saved host → verify the host key → connect** with one SSH terminal through an optional gateway on the target network.

The terminal view needs a connection status, disconnect control, and a visible response to a failed connection or changed host key. Define how the browser and gateway handle credentials and active terminal data before enabling the feature. Extend to RDP and VNC after the SSH prototype proves the browser and gateway design. [Browser access architecture](web-sync-plan.md#browser-access-to-remote-hosts)

## Delivery and acceptance

1. **Portal skeleton.** Implement first-account setup, sign-in, registration, account recovery, account, and devices. Run setup and invite redemption on a clean Compose stack without SMTP. Exercise empty, populated, signed-out, and expired-session states on desktop and phone widths.
2. **Native enrollment.** Use two app installations to approve enrollment, rename one in the portal, and revoke it. Verify that revocation blocks refresh and sync while the other installation continues to sync. Cover deny and expired requests.
3. **Provider and preference screens.** Test that an instance renders only its enabled sign-in options. Verify preference changes and resets in the app and exercise a simultaneous app and web edit.
4. **Browser SSH prototype.** From a signed-in browser, unlock a test vault, connect to one authorized saved SSH host, and disconnect. Exercise an unavailable gateway and a changed host key.

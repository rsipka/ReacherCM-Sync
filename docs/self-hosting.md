# Run Reacher CM Sync with Docker Compose

The current build includes the [web account portal](web-ui-plan.md) and PostgreSQL. It supports local sign-in, invitations, password change and recovery, and browser sessions.

## Start a local instance

Copy `.env.example` to `.env` and set `POSTGRES_PASSWORD` to a new random value. Use `openssl rand -hex 32` to generate a value. Then run the stack and issue the first-account setup link.

```sh
docker compose up --build -d
docker compose exec app /reachersync setup
```

Open the URL printed by the setup command in a browser, create an account, and sign in. The link expires after 30 minutes and works once. Running the setup command again before setup completes replaces the old link.

The local portal is at `http://localhost:8080`. To use a different port, update both `HTTP_PORT` and `PUBLIC_URL` in `.env`.

## Invite or recover an account

Invite-only registration is the default. To invite someone or issue a reset link, run the matching command from the Compose host.

```sh
docker compose exec app /reachersync invite
docker compose exec app /reachersync reset-password USERNAME
```

The first account created during setup can open **Users** in the portal to search accounts and generate invitations or password reset links for members. On existing installations, grant access to a trusted administrator from the Compose host:

```sh
docker compose exec app /reachersync admin grant USERNAME
docker compose exec app /reachersync admin revoke USERNAME
```

Administrators can issue reset links for regular users, so grant this role only to people you trust with that responsibility. Reset links for server administrators are issued from the Compose host. Server administration and organization membership are separate roles.

Under **Vaults**, owners can set a portal label and revoke a shared vault grant. Revocation pauses uploads until the vault owner completes key rotation in Reacher CM.

Share the resulting link privately. Invitations expire after 24 hours. Reset links expire after 30 minutes. Each link works once. A successful reset ends existing browser sessions for that account. In **Settings → Registration**, an administrator can let anyone who can reach the portal register.

## Serve over HTTPS

Run a TLS reverse proxy on the host and forward to the app's loopback port while preserving the original `Host` header. Set `PUBLIC_URL` to the exact external HTTPS origin, then recreate the app container. PostgreSQL stays on the Compose network. The portal starts with secure browser cookies when its configured origin uses HTTPS.

## Sign in with a passkey

Sign in and open **Account → Passkeys**. Enter a name and your current password, then select **Add passkey**. Your browser opens its passkey picker so you can save the credential to a password manager, a device, or a compatible security key. The portal lists registered passkeys and their last use. To remove one, select **Remove passkey** and confirm with your password.

On the sign-in page, choose **Sign in with a passkey**. You can use it for portal sign-in and when approving a Reacher CM desktop installation in the browser. Username and password sign-in remains available.

Passkeys require a browser with WebAuthn support and an HTTPS hostname in `PUBLIC_URL`. Loopback development can use `http://localhost`. Open the portal at the configured origin. Moving to a new hostname requires adding passkeys again for that hostname.

## Server settings

Sign in as a server administrator and open **Settings** in the navigation. Changes to registration, OpenID Connect, and SMTP take effect when saved. The page requires your current password for changes and test emails.

Deployment environment values are the defaults. Saving a section in the portal overrides those defaults for the section. **Use deployment defaults** discards the section's portal override. Database connection, listener, public URL, and request size limits are set on the deployment.

Compose creates an encryption key in the `settings-key` volume. The key encrypts saved settings, including OIDC client secrets and SMTP passwords, in PostgreSQL. Store the key separately from the database dump. For a standalone binary, set `SETTINGS_KEY_FILE` to a file in a persistent directory writable by the service account. If the file is absent, the server creates it. An existing key must contain exactly 32 raw bytes. Without a key file, credentials can be supplied through the environment.

The Compose stack uses one app instance. Runtime settings changes apply to that instance immediately.

### OpenID Connect

The portal supports one OpenID Connect provider. Register a confidential web client with the provider using the authorization code flow and PKCE with `S256`. Use the redirect URL shown in Settings, which is the public portal URL plus `/oidc/callback`. The issuer, authorization endpoint, token endpoint, and signing-key endpoint must use HTTPS.

Enable OpenID Connect in **Settings**, provide the issuer URL, display name, client ID and client secret, and save. The server checks provider discovery before applying the change. If discovery fails during startup, local sign-in and Settings remain available so an administrator can fix the provider configuration. To supply deployment defaults, set `OIDC_ENABLED`, `OIDC_ISSUER`, `OIDC_NAME`, `OIDC_CLIENT_ID` and `OIDC_CLIENT_SECRET`.

Users first sign in with their local username and password and link the provider under **Account → Sign-in provider**. They can then use **Continue with** on the sign-in page, including when approving a Reacher CM device. Disable the option in **Settings** to turn off provider sign-in. Local sign-in, saved links, existing sessions, and enrolled devices remain available.

### Email (SMTP)

Set the relay host and port, connection security, sender address, and optional username and password. The server supports STARTTLS and implicit TLS with certificate verification. Save the settings, then send a test email to the address on your **Account** page. Invitations and password resets use the existing one-time links.

Deployment defaults are available through `SMTP_ENABLED`, `SMTP_HOST`, `SMTP_PORT`, `SMTP_TLS` (`starttls` or `implicit`), `SMTP_FROM`, `SMTP_USERNAME`, and `SMTP_PASSWORD`.

## Back up and restore

### Schedule backups

Open **Settings → Backups** as a server administrator. Choose a daily time in UTC and how many archives to keep, then enable and save the schedule. **Back up now** works with the schedule disabled. The page shows the next scheduled time, worker status, and the last 20 runs. If the worker is down when a backup is due, it runs one overdue backup when it returns.

The Compose `backup` service creates PostgreSQL custom-format archives. The schedule starts disabled. The worker receives backup requests through PostgreSQL and stores archives in the `backups` volume. It checks the archive catalog before publishing a file and prunes older tracked archives after a successful backup.

To store archives in a dedicated host directory, set `BACKUP_DIR` in `.env` and recreate the backup service. Give the PostgreSQL user in the worker container write access to the directory. Keep archives private. They contain account and sync metadata and use filesystem permissions for protection. Keep a copy away from the server to recover after disk loss.

Export a completed archive using the filename shown in the portal.

```sh
docker compose cp backup:/backups/ARCHIVE.dump ./reachersync.dump
```

For a standalone installation, run `reachersync backup-worker` alongside the app with PostgreSQL client tools matching the server major version. Set `PGHOST`, `PGDATABASE`, `PGUSER` and the applicable connection and authentication environment variables. Set `BACKUP_ROOT` to a directory writable by the worker. It defaults to `/backups`.

### Restore an archive

Keep the dump, deployment `.env`, and the 32-byte `key` from the Compose `settings-key` volume. Store the key separately from the archive. Export the key with `docker compose cp app:/settings/key ./settings.key` on the original installation and set the exported file to mode 0600. The key is required to read server settings saved with encryption.

In a fresh Compose project, start the database and wait for its health check. Create the app container without starting it. Copy the settings key into its volume with ownership for the app user (UID 65532), then restore the database.

```sh
docker compose up -d db
docker compose create --build app
settings_volume=$(docker inspect --format \
  '{{range .Mounts}}{{if eq .Destination "/settings"}}{{.Name}}{{end}}{{end}}' \
  "$(docker compose ps -aq app)")
docker run --rm --user 0 --entrypoint install \
  --mount "type=volume,source=$settings_volume,target=/settings" \
  --mount "type=bind,source=$PWD/settings.key,target=/restore.key,readonly" \
  docker.io/library/postgres:18-trixie -o 65532 -g 65532 -m 0600 /restore.key /settings/key
docker compose exec -T db pg_restore -U reachersync -d reachersync \
  --no-owner --no-privileges --single-transaction --exit-on-error < reachersync.dump
docker compose up -d --build
```

You can also create an on-demand archive directly from PostgreSQL, for example before an upgrade.

```sh
docker compose exec -T db pg_dump -U reachersync -d reachersync -Fc > reachersync.dump
```

## Development checks

With Go 1.27 available, run `go test ./...` and `go vet ./...`. To include the PostgreSQL portal integration test, set `REACHERSYNC_TEST_DATABASE_URL` to a disposable, empty database before running the tests.

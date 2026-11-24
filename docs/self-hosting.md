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

Share the resulting link privately. Invitations expire after 24 hours. Reset links expire after 30 minutes. Each link works once. A successful reset ends existing browser sessions for that account. For an instance where anyone who can reach the portal may register, set `REGISTRATION_MODE=open` and recreate the app container.

## Serve over HTTPS

Run a TLS reverse proxy on the host and forward to the app's loopback port while preserving the original `Host` header. Set `PUBLIC_URL` to the exact external HTTPS origin, then recreate the app container. PostgreSQL stays on the Compose network. The portal starts with secure browser cookies when its configured origin uses HTTPS.

## Back up and restore

Use the database tools in the running Postgres container to create a logical backup.

```sh
docker compose exec -T db pg_dump -U reachersync -d reachersync -Fc > reachersync.dump
```

Store the dump and `.env` securely. To test recovery, start only the database for a fresh Compose project with a fresh volume, wait for its health check, and restore before starting the app.

```sh
docker compose exec -T db pg_restore -U reachersync -d reachersync < reachersync.dump
docker compose up -d
```

## Development checks

With Go 1.27 available, run `go test ./...` and `go vet ./...`. To include the PostgreSQL portal integration test, set `REACHERSYNC_TEST_DATABASE_URL` to a disposable, empty database before running the tests.

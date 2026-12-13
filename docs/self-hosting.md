# Run Reacher CM Sync with Docker Compose

The stack includes the Sync server and web account portal, PostgreSQL, and a backup worker. The published app and backup images support Linux x86-64.

## Choose the parts to run

`docker compose up` starts the Sync server, PostgreSQL and the backup worker. Optional parts are Compose profiles, chosen with `COMPOSE_PROFILES` in `.env` (comma-separated):

| Profile | Starts | Needed for |
| --- | --- | --- |
| (empty) | `app`, `db`, `backup` | Accounts, vault and settings sync |
| `link` | `link-hub` | [Reacher Link](reacher-link.md) agents (*Connect through* in the apps, SSH in the web app) |
| `web` | `web` | The [web app](web-app.md) (beta) |

```dotenv
# Sync only
COMPOSE_PROFILES=
# Sync, Reacher Link and the web app
COMPOSE_PROFILES=link,web
```

The registry, proxy, Caddy and Traefik overrides cover every part, so `COMPOSE_FILE` stays the same whichever parts run. After changing `COMPOSE_PROFILES`, run `docker compose up -d --wait`; to stop a part you turned off, run `docker compose up -d --wait --remove-orphans`.

## Install from GHCR

On the Docker host, use Docker Compose 2.24.4 or later. Choose a published tag from [GitHub Releases](https://github.com/rsipka/ReacherCM-Sync/releases) and check out that tag for its Compose files. The example uses `v0.1.0`. Use the same tag for the app and backup worker.

```sh
git clone https://github.com/rsipka/ReacherCM-Sync.git
cd ReacherCM-Sync
git switch --detach v0.1.0
cp .env.example .env
openssl rand -hex 32
```

Set `POSTGRES_PASSWORD` in `.env` to the generated value. Uncomment these two lines in the same file to use the published images.

```dotenv
COMPOSE_FILE=compose.yaml:compose.registry.yaml
REACHERSYNC_IMAGE_TAG=v0.1.0
```

Pin a version for deployments you need to reproduce. Use `latest` to follow stable releases, `edge` to follow prereleases, or `nightly` to try the latest nightly build from `main`. A moving tag changes your running containers when you pull and recreate them. Nightly images are replaced, so choose a versioned release tag when you need a build you can pull again later.

If the GHCR packages are private, sign in with an account that can read both packages and a classic GitHub personal access token with `read:packages`. GitHub repository visibility does not control container package visibility. Run this in Bash as the same user who runs Docker Compose. You can also [build from source](#build-from-source).

```sh
read -r -s -p 'GHCR token: ' GHCR_TOKEN
printf '\n'
printf '%s\n' "$GHCR_TOKEN" | docker login ghcr.io -u YOUR_GITHUB_USERNAME --password-stdin
unset GHCR_TOKEN
```

For a local instance, the default portal URL is `http://localhost:8080`. To put it behind a proxy, follow [Serve over HTTPS](#serve-over-https) before issuing the first-account link.

```sh
docker compose pull
docker compose up -d --no-build --wait
docker compose exec app /reachersync setup
```

Open the URL printed by the setup command, create an account, and sign in. The link expires after 30 minutes and works once. Running the setup command again before setup completes replaces the old link.

All services use `restart: unless-stopped`, so the stack starts again after a reboot when the Docker service is enabled at boot (`systemctl enable docker`). After a reboot Docker starts the containers itself and does not wait for health checks; if the app or backup worker starts before PostgreSQL is ready, it exits and Docker restarts it until the database accepts connections. A service you stopped with `docker compose stop` stays stopped.

Follow [Upgrade and roll back](#upgrade-and-roll-back) before changing the installed version.

### Check the running release

Signed-in system administrators see a portal notification when the running server differs from the release selected by `REACHERSYNC_IMAGE_TAG`. Open **Settings → Server release** for the running version, configured tag, and check status.

A pinned tag is compared directly with the running version. With `latest`, `edge`, or `nightly`, the server checks GitHub Container Registry at startup and every 15 minutes, comparing the published image's version and commit with the running build. The portal displays the result on the next page load. The source-build Compose setup leaves release checks disabled.

Public images can be checked anonymously. To check a private image on a moving tag, set `REACHERSYNC_GHCR_USERNAME` and `REACHERSYNC_GHCR_TOKEN` in `.env` and recreate the app container. Use a GitHub username and a classic personal access token with `read:packages` access to the app image. These credentials are used for the portal check. The Docker host still uses its own registry login to pull the images.

### Build from source

Clone the repository, select the source revision you want to run, and copy `.env.example` to `.env`. Set a generated `POSTGRES_PASSWORD` and leave the registry override disabled. Run `docker compose up -d --build --wait`, then run `docker compose exec app /reachersync setup` for a fresh database.

Signed-in pages show the running server version and Git commit in the footer. Published builds include both automatically. To include the current checkout's metadata in a source build, pass it to Compose when you build from that checkout.

```sh
BUILD_VERSION="$(git describe --tags --exact-match HEAD 2>/dev/null || printf development)" \
BUILD_COMMIT="$(git rev-parse HEAD)" \
docker compose up -d --build --wait
```

## Upgrade and roll back

1. Review the [release notes](https://github.com/rsipka/ReacherCM-Sync/releases) and [client compatibility](compatibility.md). Record the existing app and worker tag or commit, the Compose project name, and the PostgreSQL major version.
2. Before the upgrade, take a fresh [PostgreSQL dump](#restore-an-archive) and preserve the deployment configuration, settings key, and any retained archive files you need. Keep a copy outside the Compose host.
3. Review the new tag's Compose files and environment settings. Keep the existing Compose project, `.env`, and persistent mounts. Set `REACHERSYNC_IMAGE_TAG` to the chosen release and run `docker compose pull` followed by `docker compose up -d --no-build --wait`. Build from the chosen source revision if you run your own images. The server applies database migrations when it starts.
4. Check `docker compose ps`, the public `/healthz` endpoint, and the portal footer's version. Sign in, verify that an enrolled app can check its connection and sync a vault, and check the backup worker and a retained download if backups are enabled. Use `docker compose logs app db backup` to diagnose startup or backup problems.

For a rollback after the database was migrated, use the previous server and worker build with the pre-upgrade dump and settings key. Restore into a fresh project first and verify it before routing users to it. Switching the image tag alone leaves the migrated schema in place. To move PostgreSQL itself to a new major version, follow [Upgrade PostgreSQL](#upgrade-postgresql).

## Upgrade PostgreSQL

Compose runs PostgreSQL 18 by default and also supports 19. The PostgreSQL image keeps each major version's data in its own directory of the `postgres-data` volume and refuses to start a newer major on older data. Moving to a new major is a dump and restore, which takes the service offline for a few minutes. Test it on a copy of the deployment first if you can.

1. Update the Sync server to a release whose backup image includes the new client tools. `docker compose exec backup ls /usr/lib/postgresql` must list `19`. The worker uses the client tools that match the running server.
2. Take a dump with the current version and keep a copy outside the Compose host:

   ```sh
   docker compose exec -T db pg_dump -U reachersync -d reachersync -Fc > reachersync-pg18.dump
   ```

3. Stop the stack and move the old data directory aside. It stays in the volume for a rollback.

   ```sh
   docker compose stop
   docker compose run --rm --no-deps --entrypoint mv db \
     /var/lib/postgresql/18/docker /var/lib/postgresql/18/pre-upgrade
   ```

4. Set `POSTGRES_VERSION=19` in `.env`, start only the database, restore the dump, then start everything:

   ```sh
   docker compose up -d --wait db
   docker compose exec -T db pg_restore -U reachersync -d reachersync \
     --no-owner --no-privileges --single-transaction --exit-on-error < reachersync-pg18.dump
   docker compose up -d --no-build --wait
   ```

   Do not start the app before the restore. It would create an empty schema and the restore would fail.

5. Check `docker compose exec db psql -U reachersync -c 'select version()'`, sign in to the portal, sync a vault from an enrolled app, and run a backup from **Settings → Backups**.

To roll back before anything important changed, run `docker compose stop`, set `POSTGRES_VERSION=18`, move `/var/lib/postgresql/18/pre-upgrade` back to `/var/lib/postgresql/18/docker` with the same `docker compose run` command, and start the stack. Changes made on the new version are lost. Once you are satisfied, free the space with `docker compose run --rm --no-deps --entrypoint rm db -rf /var/lib/postgresql/18`.

Archives created on PostgreSQL 19 may not restore into PostgreSQL 18. Keep the pre-upgrade dump until you no longer need to go back.

For a standalone installation, use `pg_upgrade` or a dump and restore as described in the PostgreSQL documentation, and install client tools for the new major for the backup worker.

## Change the portal theme

In **Account Settings → Appearance**, choose **System**, **Light**, or **Dark**, then select **Save theme**. The portal saves this choice to your account for signed-in pages. System follows the browser’s system appearance and is the default for new and existing accounts. Set the Reacher CM app theme separately under **Preferences**. The sign-in and setup pages follow the browser’s system appearance.

## Invite or recover an account

Invite-only registration is the default. To invite someone or issue a reset link, run the matching command from the Compose host.

```sh
docker compose exec app /reachersync invite
docker compose exec app /reachersync reset-password USERNAME
```

The first account created during setup can open **Users** in the portal to search accounts and generate invitations or password reset links for members. With SMTP enabled, enter a recipient when creating an invitation, or select **Email reset link** for a user with a verified email address. Account invitations, password resets, and address verification emails include HTML and plain-text versions. If the relay rejects an invitation or reset email, the portal gives you a link to share privately. On existing installations, grant access to a trusted administrator from the Compose host:

```sh
docker compose exec app /reachersync admin grant USERNAME
docker compose exec app /reachersync admin revoke USERNAME
```

Administrators can issue reset links for regular users, so grant this role only to people you trust with that responsibility. Reset links for server administrators are issued from the Compose host. Server administration and organization membership are separate roles.

Under **Vaults**, owners can set a portal label and revoke a shared vault grant. Revocation pauses uploads until the vault owner completes key rotation in Reacher CM.

Share the resulting link privately. Invitations expire after 24 hours. Reset links expire after 30 minutes. Each link works once. A successful password change or reset ends the account’s browser sessions and cancels unredeemed device approvals. Enrolled devices stay connected. After the password reset is complete, open the user in **Users** and select **Revoke all sessions and devices** if every installation needs to sign in again. For a server administrator account, sign in to the account and remove installations from **Devices**.

In **Settings → Registration**, an administrator can let anyone who can reach the portal register.

### Manage account access

In **Users**, open a username to see its email, synced personal and shared vault counts, status, active devices, and recent access changes. **Revoke all sessions and devices** signs the user out and requires fresh approval for every installation. **Suspend account** also blocks sign-in until an administrator selects **Reactivate account**. Reactivating an account allows sign-in again. Previously revoked sessions and devices still require fresh approval.

These actions cancel pending device approvals and password reset links. Vault data and organization memberships are retained. Updated clients lock this account’s Sync-backed vaults when they receive the suspension status. Local data stays on the device and can be reopened after the user signs in and enrolls again. An offline device learns about the suspension when it checks in. Server administrator accounts are protected from these web controls.

By default, a server administrator can manually delete a regular account from its **Users** detail page after 30 consecutive days of suspension. Reactivating and suspending again starts a new 30-day wait. Before deletion, remove the user from every organization through the normal member-removal workflow. Transfer any shared vaults the user owns before removing their membership. A user who owns an organization can stay suspended while that organization is retained.

Set `ALLOW_IMMEDIATE_ACCOUNT_DELETION=true` in the app environment to skip the 30-day wait. The default is `false`. For Docker Compose, add the setting to `.env` and run `docker compose up -d app` to recreate the service. For a standalone binary, set the environment variable and restart the server. An administrator must still suspend the account and manually confirm deletion. Organization membership and administrator-account protections still apply.

Deletion requires the exact username and the administrator's current password. It removes the account, sync preferences, personal vault and snapshots, and linked sign-in methods from the live server. The server keeps an audit record and reserves the former username to prevent another account from taking it over. Copies on devices and in older backups can remain.

### Manage organizations

Everyone opens **Organizations** to find their organizations and see their role. Server administrators see every organization in the same searchable directory, with the owner, member count, and synced vault count. Open an organization for the membership actions available to your role. Server administrators also see a **Server administration** section with rename and delete controls. Organization names are checked for uniqueness regardless of case and surrounding whitespace. Existing duplicates keep their names until a server administrator renames them.

To delete an organization, open it in **Organizations**, enter its current name and your current password, and select **Delete organization**. This permanently removes its shared vaults and their server-side history, memberships, and invitations. Member accounts and personal vaults remain. A deletion audit record stays on the server. Previously downloaded copies and server backup archives can still hold the data.

The **Vaults** inventory shows the size of the current encrypted bundle for each synced vault you can access. Session records are encrypted before upload, and current clients supply no session count.

## Serve over HTTPS

If you use a web application firewall, see the [Sync WAF policy and NPMplus examples](waf.md).

Use a dedicated hostname. Point its DNS at your reverse proxy and set the exact public origin in `.env`.

```dotenv
PUBLIC_URL=https://sync.example.com
```

Replace `sync.example.com` in the examples with your hostname. Forward requests at `/` and preserve the original HTTP `Host` header. Set the trusted proxy addresses below and apply your chosen configuration. Then run `docker compose up -d --no-build --wait` from the Sync directory. Check the route with `curl -fsS https://sync.example.com/healthz`.

For Caddy and Traefik, save the examples beside `compose.yaml` and add the chosen override to the end of `COMPOSE_FILE` in `.env`. The proxy and app share a Docker network. The app's host port is removed and the database remains on the default network.

### Reacher Link hub and web app

Two more services answer on the same hostname, under their own paths. Route them before the catch-all route to the app and keep the path prefix (don't strip it):

| Path | Service | Host port (loopback) | Notes |
| --- | --- | --- | --- |
| `/link/` | `link-hub:8080` | `LINK_HUB_PORT`, default 8081 | Only with the `link` profile. WebSocket upgrades, long-lived connections (1 hour read/send timeout or more) |
| `/web/` | `web:8080` | `WEB_APP_PORT`, default 8082 | Only with the `web` profile; see [Web app](web-app.md) |
| everything else | `app:8080` | `HTTP_PORT`, default 8080 | |

Both are optional (see [Choose the parts to run](#choose-the-parts-to-run)). Each example below routes all three; leave out the paths of parts you don't run. See [Reacher Link](reacher-link.md) for agents and access rules, and `.env.example` for the `LINK_*` and `WEB_APP_*` settings. Check the routes with `curl -fsS https://sync.example.com/link/v1/healthz` and `curl -fsS https://sync.example.com/web/healthz`.

### Stream sync change hints through a proxy

`GET /api/v1/events` is an authenticated Server-Sent Events stream. The upstream
sets `X-Accel-Buffering: no` and sends a heartbeat every 20 seconds. Forward the
authorization header, honor the buffering header or disable buffering for this
route, and allow at least 60 seconds between upstream reads. Preserve the
ordinary API timeouts and upload rules for other routes. Check that the stream
flushes its initial `ready` event before deploying a proxy change. Polling still
works if the proxy or database listener interrupts streaming.


### Preserve per-client login limits

Set `TRUSTED_PROXIES` in `.env` to the comma-separated IP addresses or CIDRs of your reverse proxies as seen by the Sync app. This example trusts a proxy connecting from `172.30.40.2`.

```dotenv
TRUSTED_PROXIES=172.30.40.2
```

Configure the internet-facing proxy to replace incoming `X-Forwarded-For` with the actual client IP. If there are additional trusted proxies between it and Sync, list those addresses too and have each append its connection peer to the header. The app reads the chain from the right and uses the first address outside the trusted ranges. Leave the setting empty for direct connections.

Prefer a fixed IP for each proxy container. Use a CIDR only when every address in that range is reserved for trusted proxies. For a host proxy, use the source address seen inside the app container, which may be a bridge gateway even when the proxy forwards to the host's loopback port. Keep the app port private so requests reach it through the configured proxy.

### Existing reverse proxy on a shared Docker network

Use `compose.proxy.yaml` when your reverse proxy already runs in a separate Docker stack on the same host. Make sure the shared Docker network exists and the proxy container is attached to it. Set these values in the Sync stack's `.env` for a GHCR installation.

```dotenv
COMPOSE_FILE=compose.yaml:compose.registry.yaml:compose.proxy.yaml
REACHER_PROXY_NETWORK=proxy
```

For a source build, use `COMPOSE_FILE=compose.yaml:compose.proxy.yaml` and run `docker compose up -d --build --wait`. Set `REACHER_PROXY_NETWORK` to the existing network's name if it differs from `proxy`, the default.

Point the proxy at these names on the shared network. They don't depend on the Compose project name, so they don't clash with other stacks' `app` services:

| Path | Forward to |
| --- | --- |
| `/link/` | `http://reachersync-link-hub:8080` (with the `link` profile) |
| `/web/` | `http://reachersync-web:8080` (with the `web` profile) |
| everything else | `http://reachersync-app:8080` |

The override removes the services' host ports, so nothing listens on the Docker host, not even on loopback; use `docker compose exec app ...` for setup and admin commands. The app also stays on the default network to reach PostgreSQL. PostgreSQL and the backup worker use only the default network. Set `TRUSTED_PROXIES` to the proxy container's address on the shared network (`docker network inspect proxy`); give the proxy a fixed address there or trust the network's subnet only if nothing else untrusted is attached to it.

### Caddy in Docker

Save this as `compose.caddy.yaml` and set `COMPOSE_FILE=compose.yaml:compose.registry.yaml:compose.caddy.yaml`.

```yaml
services:
  app:
    ports: !reset []
    networks: [default, proxy]
  link-hub:
    ports: !reset []
    networks: [default, proxy]
  web:
    ports: !reset []
    networks: [default, proxy]
  caddy:
    image: docker.io/library/caddy:2
    restart: unless-stopped
    ports:
      - "80:80"
      - "443:443"
    volumes:
      - ./Caddyfile:/etc/caddy/Caddyfile:ro
      - caddy-data:/data
    networks: [proxy]
networks:
  proxy:
volumes:
  caddy-data:
```

Save this as `Caddyfile`. Caddy obtains and renews the certificate when ports 80 and 443 are reachable.

```caddyfile
sync.example.com {
    reverse_proxy /link/* link-hub:8080
    reverse_proxy /web/* web:8080
    redir /web /web/ permanent
    reverse_proxy app:8080
}
```

Caddy passes WebSocket upgrades and keeps them open without extra settings.

[Caddy reverse proxy documentation](https://caddyserver.com/docs/caddyfile/directives/reverse_proxy)

### Traefik in Docker

Save this as `compose.traefik.yaml` and set `COMPOSE_FILE=compose.yaml:compose.registry.yaml:compose.traefik.yaml`. Replace `ops@example.com` with your ACME contact. Port 443 must be reachable for the TLS challenge.

```yaml
services:
  app:
    ports: !reset []
    networks: [default, proxy]
  link-hub:
    ports: !reset []
    networks: [default, proxy]
  web:
    ports: !reset []
    networks: [default, proxy]
  traefik:
    image: docker.io/library/traefik:v3
    restart: unless-stopped
    command:
      - --entrypoints.web.address=:80
      - --entrypoints.web.http.redirections.entrypoint.to=websecure
      - --entrypoints.websecure.address=:443
      - --providers.file.filename=/etc/traefik/sync.yaml
      - --certificatesresolvers.letsencrypt.acme.email=ops@example.com
      - --certificatesresolvers.letsencrypt.acme.storage=/letsencrypt/acme.json
      - --certificatesresolvers.letsencrypt.acme.tlschallenge=true
    ports:
      - "80:80"
      - "443:443"
    volumes:
      - ./traefik-sync.yaml:/etc/traefik/sync.yaml:ro
      - traefik-acme:/letsencrypt
    networks: [proxy]
networks:
  proxy:
volumes:
  traefik-acme:
```

Save this as `traefik-sync.yaml`.

```yaml
http:
  routers:
    reachercm-sync:
      rule: Host(`sync.example.com`)
      entryPoints: [websecure]
      service: reachercm-sync
      tls:
        certResolver: letsencrypt
    reachercm-link:
      rule: Host(`sync.example.com`) && PathPrefix(`/link/`)
      priority: 100
      entryPoints: [websecure]
      service: reachercm-link
      tls:
        certResolver: letsencrypt
    reachercm-web:
      rule: Host(`sync.example.com`) && (Path(`/web`) || PathPrefix(`/web/`))
      priority: 100
      entryPoints: [websecure]
      service: reachercm-web
      tls:
        certResolver: letsencrypt
  services:
    reachercm-sync:
      loadBalancer:
        passHostHeader: true
        servers:
          - url: http://app:8080
    reachercm-link:
      loadBalancer:
        passHostHeader: true
        servers:
          - url: http://link-hub:8080
    reachercm-web:
      loadBalancer:
        passHostHeader: true
        servers:
          - url: http://web:8080
```

Traefik passes WebSocket upgrades through by default. Remove the `reachercm-web` router and service if you don't run the web app.

[Traefik file provider documentation](https://doc.traefik.io/traefik/reference/dynamic-configuration/file/)

### NPMplus in a separate Docker stack

**NPMplus on a Docker network (recommended).** Attach the NPMplus container to the shared network and use `compose.proxy.yaml` as in [Existing reverse proxy on a shared Docker network](#existing-reverse-proxy-on-a-shared-docker-network); Sync then publishes no ports. In NPMplus, add a **Proxy Host**:

| Field | Value |
| --- | --- |
| Domain Names | `sync.example.com` |
| Scheme | `http` |
| Forward Hostname / IP | `reachersync-app` |
| Forward Port | `8080` |

**NPMplus with `network_mode: host`.** Keep Sync's default loopback ports (no `compose.proxy.yaml`) and use `127.0.0.1` with `HTTP_PORT` (default `8080`) instead, and `127.0.0.1:8081` / `127.0.0.1:8082` for the locations below.

Select or request a certificate in the **SSL** tab and enable **Force SSL**. NPMplus forwards the original host through its generated proxy configuration.

The Reacher Link hub and the web app need their own locations on the same Proxy Host. Add them in either of two ways:

- **Custom locations tab.** Add a location for each part. NPMplus strips the location path before proxying, so put the path back after the host name, as shown; the services expect requests under `/link/` and `/web/`.

  | Location | Scheme | Forward Hostname / IP | Port | Advanced (gear icon) |
  | --- | --- | --- | --- | --- |
  | `/link/` | `http` | `reachersync-link-hub/link/` | `8080` | `proxy_read_timeout 1h;` `proxy_send_timeout 1h;` `proxy_buffering off;` |
  | `/web/` | `http` | `reachersync-web/web/` | `8080` | (empty) |

  NPMplus always passes WebSocket upgrades. The gear settings keep agent connections open longer than nginx's default 60 seconds; without them agents reconnect every minute or so.
- **Advanced tab.** Paste [npmplus-link-web-locations.conf](examples/npmplus-link-web-locations.conf) below any WAF settings you already have there. It holds the same two locations with the WebSocket headers and timeouts written out, and also redirects `/web` to `/web/`. It is written for the Docker network; with host networking, replace the names with `127.0.0.1`.

Delete the `/web/` location if you don't run the web app, and change the ports if you set `LINK_HUB_PORT` or `WEB_APP_PORT` (host networking only). On the Docker network all three services listen on port 8080.

If NPMplus runs on a different machine, save this as `compose.npmplus-remote.yaml` on the Sync host and append it to `COMPOSE_FILE`. Replace `192.0.2.10` with the Sync host's private or VPN address, and restrict inbound TCP port 8080 to the proxy using firewall rules that apply to Docker-published ports. Use that address as the forwarding address in NPMplus.

```yaml
services:
  app:
    ports: !override
      - "192.0.2.10:8080:8080"
  link-hub:
    ports: !override
      - "192.0.2.10:8081:8080"
  web:
    ports: !override
      - "192.0.2.10:8082:8080"
```

Restrict ports 8081 and 8082 to the proxy as well, and use `192.0.2.10` with ports 8081 and 8082 as the forward addresses of the two locations.

[NPMplus host networking](https://github.com/ZoeyVid/NPMplus/discussions/691)

### Nginx on the host

Keep Sync's loopback binding and point the system Nginx directly at it. Replace the certificate paths with the certificate and key issued for your domain. If you changed `HTTP_PORT`, use that port in `proxy_pass`. The `66m` upload limit accommodates vault uploads and key-rotation metadata at the app's maximum configured vault size.

```nginx
server {
    listen 80;
    server_name sync.example.com;
    return 301 https://sync.example.com$request_uri;
}

server {
    listen 443 ssl;
    server_name sync.example.com;

    ssl_certificate     /path/to/fullchain.pem;
    ssl_certificate_key /path/to/privkey.pem;
    client_max_body_size 66m;

    location / {
        proxy_pass http://127.0.0.1:8080;
        proxy_http_version 1.1;
        proxy_set_header Host $http_host;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_set_header X-Forwarded-For $remote_addr;
    }
}
```

Run `sudo nginx -t` and, if it passes, reload Nginx with `sudo systemctl reload nginx`.

[Nginx reverse proxy documentation](https://nginx.org/en/docs/http/ngx_http_proxy_module.html)

## Sign in with a passkey

Sign in and open **Account Settings → Sign-in methods**. Enter a name and your current password, then select **Add passkey**. Your browser opens its passkey picker so you can save the credential to a password manager, a device, or a compatible security key. The portal lists registered passkeys and their last use. To remove one, select **Remove passkey** and confirm with your password.

On the sign-in page, choose **Sign in with a passkey**. You can use it for portal sign-in and when approving a Reacher CM desktop installation in the browser. Username and password sign-in remains available.

Passkeys require a browser with WebAuthn support and an HTTPS hostname in `PUBLIC_URL`. Loopback development can use `http://localhost`. Open the portal at the configured origin. Moving to a new hostname requires adding passkeys again for that hostname.

## Portal two-factor authentication

Server administrators must enroll an authenticator app at their next portal sign-in, including after a new setup or promotion. Existing administrator browser sessions must sign in again. The settings encryption key protects authenticator secrets in PostgreSQL. Compose supplies it automatically. Set a persistent `SETTINGS_KEY_FILE` before upgrading a standalone deployment and retain that key with your recovery materials.

Administrators can choose **Remove or replace authenticator** in **Account Settings → Two-factor authentication** and confirm with their current password. This signs them out of all browser sessions and invalidates their recovery codes. The next sign-in requires authenticator setup before they can use the portal.

Other users can enable two-factor authentication in **Account Settings → Two-factor authentication**. They can choose an authenticator app or email codes when SMTP is enabled and their account has a verified email address. Users with email codes enabled must disable two-factor authentication before changing their email address.

Two-factor authentication applies after password, linked OIDC, or passkey sign-in. It also applies before approving a new Reacher CM device in the browser. Existing enrolled devices continue to sync with their device tokens.

At enrollment, save the one-use recovery codes. A recovery code can complete sign-in when the authenticator or email is unavailable. If a user loses access to their method and recovery codes, a server operator can verify their identity and clear their enrollment with `reachersync reset-two-factor USERNAME`. This clears browser sessions and recovery codes. Administrators must enroll again on their next sign-in.

```sh
docker compose exec app /reachersync reset-two-factor USERNAME
```

## Server settings

Sign in as a server administrator and open **Settings** in the navigation. Use the **Registration**, **OpenID Connect**, **Email (SMTP)**, and **Backups** tabs. Changes to registration, OpenID Connect, and SMTP take effect when saved. Changes and test emails require your current password.

Deployment environment values are the defaults. Saving a section in the portal overrides those defaults for the section. **Use deployment defaults** discards the section's portal override. Database connection, listener, public URL, and request size limits are set on the deployment.

Compose creates an encryption key in the `settings-key` volume. The key encrypts saved settings, including OIDC client secrets and SMTP passwords, in PostgreSQL. Store the key separately from the database dump. For a standalone binary, set `SETTINGS_KEY_FILE` to a file in a persistent directory writable by the service account. If the file is absent, the server creates it. An existing key must contain exactly 32 raw bytes. Without a key file, credentials can be supplied through the environment.

The Compose stack uses one app instance. Runtime settings changes apply to that instance immediately.

### OpenID Connect

The portal can show Google, Apple, and a custom OpenID Connect provider together. Enable the named providers through the deployment environment. In **Account Settings → Sign-in methods**, users sign in with their local account and confirm their current password to link each provider. They can then use it at portal sign-in and when approving a Reacher CM device. Each link identifies a provider account by issuer and subject. Existing local sign-in, two-factor authentication, and enrollment rules also apply to provider sign-in.

#### Google

In Google Cloud, create an OAuth client of type **Web application**. Register the exact public portal origin plus `/oidc/google/callback` as an authorized redirect URI, then add the client credentials to the app environment and recreate the app service.

```dotenv
OIDC_GOOGLE_CLIENT_ID=your-google-web-client-id
OIDC_GOOGLE_CLIENT_SECRET=
```

[Google OpenID Connect setup](https://developers.google.com/identity/openid-connect/openid-connect)

#### Apple

Create a **Services ID** associated with a primary App ID enabled for Sign in with Apple. Register the portal's public domain and the full HTTPS return URL ending in `/oidc/apple/callback`. Create a Sign in with Apple key for the same primary App ID and download its `.p8` file. The portal uses the Services ID as its client ID.

```dotenv
OIDC_APPLE_CLIENT_ID=com.example.sync
OIDC_APPLE_TEAM_ID=
OIDC_APPLE_KEY_ID=
OIDC_APPLE_PRIVATE_KEY_FILE=/run/secrets/reachersync-apple.p8
```

For Compose, add a read-only bind mount to your deployment override. Keep the key outside the repository and make it readable by the app's container user, UID 65532.

```yaml
services:
  app:
    volumes:
      - /srv/reachersync/secrets/apple-sign-in.p8:/run/secrets/reachersync-apple.p8:ro
```

Recreate the app service after adding the settings or replacing the key. Sync signs a five-minute client secret for each token exchange. Keep the same Services ID and Team ID when rotating the key to preserve existing links.

[Apple web configuration](https://developer.apple.com/help/account/capabilities/configure-sign-in-with-apple-for-the-web) · [Apple token validation](https://developer.apple.com/documentation/signinwithapplerestapi/generate-and-validate-tokens)

#### Custom provider

Configure a confidential client with authorization code flow and PKCE using `S256`. The redirect URL is your public portal origin plus `/oidc/callback`. The issuer, authorization endpoint, token endpoint, and signing-key endpoint must use HTTPS. In **Settings → OpenID Connect**, enter the issuer URL, display name, client ID, and client secret. Deployment defaults use `OIDC_ENABLED`, `OIDC_ISSUER`, `OIDC_NAME`, `OIDC_CLIENT_ID`, and `OIDC_CLIENT_SECRET`.

A working custom configuration for the same issuer takes precedence over the named provider. When switching to the named provider, register its new callback and disable the custom entry. Existing links use the same issuer and subject. If discovery fails for a provider at startup, local sign-in and the other available providers remain usable.

### Email (SMTP)

Set the relay host and port, connection security, sender address, and optional username and password. The server supports STARTTLS and implicit TLS with certificate verification. Save the settings, then enter your email address and current password in **Account Settings → Profile**. Open the verification link from your inbox and confirm, or paste the backup code into your profile. Both options use the same one-time credential and expire after 15 minutes. Password reset emails, test emails, and email two-factor authentication use verified account addresses. A verified address stays active until its replacement is verified or you remove it. Addresses entered before this requirement need verification unless they were already verified through active email two-factor authentication. Changing or removing a verified address invalidates outstanding reset links emailed to it.

Deployment defaults are available through `SMTP_ENABLED`, `SMTP_HOST`, `SMTP_PORT`, `SMTP_TLS` (`starttls` or `implicit`), `SMTP_FROM`, `SMTP_USERNAME`, and `SMTP_PASSWORD`.

## Back up and restore

### Schedule backups

Open **Settings → Backups** as a server administrator. Choose a daily time in UTC and how many archives to keep, then enable and save the schedule. **Back up now** works with the schedule disabled. The page shows the next scheduled time, worker status, and the last 20 runs plus any older retained archives. If the worker is down when a backup is due, it runs one overdue backup when it returns.

The Compose `backup` service creates PostgreSQL custom-format archives. The schedule starts disabled. The worker receives backup requests through PostgreSQL and stores archives in the `backups` volume. It checks the archive catalog before publishing a file and prunes older tracked archives after a successful backup.

To store archives in a dedicated host directory, set `BACKUP_DIR` in `.env` and recreate the app and backup services. Give the worker user (UID 999 in the Compose image) write access and the backup group (GID 999) read and traverse access to the directory. A directory owned by 999:999 with mode 0750 provides that access. The portal mounts the directory read-only. When the updated worker starts, it grants its archive files group read access, including archives created by older versions.

Server administrators can download retained archives from **Settings → Backups → Backup run history**. The PostgreSQL archive has no archive-level encryption. Account and sync metadata are readable by anyone with the file. Vault data and saved server secrets retain their existing encryption within the archive. Keep downloaded copies private and store an off-server copy for recovery.

You can also export a completed archive from the Docker host using the filename shown in the portal.

```sh
docker compose cp backup:/backups/ARCHIVE.dump ./reachersync.dump
```

For a standalone installation, run `reachersync backup-worker` alongside the app with PostgreSQL client tools matching the server major version. When several majors are installed under `/usr/lib/postgresql/<major>/bin`, the worker picks the one matching the server. Set `PGHOST`, `PGDATABASE`, `PGUSER` and the applicable connection and authentication environment variables. Set `BACKUP_ROOT` to a directory writable by the worker. It defaults to `/backups` for the worker. To enable portal downloads, set `BACKUP_ROOT` for the app as well and give its service account read access to the archive files and traverse access to the directory.

### Restore an archive

Keep the dump, deployment `.env` and overrides, and the 32-byte `key` from the Compose `settings-key` volume. If you need to retain older downloadable archives, copy the files from the `backups` volume or `BACKUP_DIR` separately. A PostgreSQL dump contains the backup records and synced data, but not the archive files themselves. Store the key separately from the archive. Export the key with `docker compose cp app:/settings/key ./settings.key` on the original installation and set the exported file to mode 0600. The key is required to read server settings saved with encryption.

Keep the recovery project off the public route while you restore and verify it. Use the compatible app, worker, and PostgreSQL versions for the dump you are restoring. In a fresh Compose project, pull the configured images and start the database. Create the app container without starting it. Copy the settings key into its volume with ownership for the app user (UID 65532), then restore the database.

```sh
docker compose pull
docker compose up -d --wait db
docker compose create app
settings_volume=$(docker inspect --format \
  '{{range .Mounts}}{{if eq .Destination "/settings"}}{{.Name}}{{end}}{{end}}' \
  "$(docker compose ps -aq app)")
docker run --rm --user 0 --entrypoint install \
  --mount "type=volume,source=$settings_volume,target=/settings" \
  --mount "type=bind,source=$PWD/settings.key,target=/restore.key,readonly" \
  docker.io/library/postgres:18-trixie -o 65532 -g 65532 -m 0600 /restore.key /settings/key
docker compose exec -T db pg_restore -U reachersync -d reachersync \
  --no-owner --no-privileges --single-transaction --exit-on-error < reachersync.dump
```

Before starting the app and worker, copy any retained archive files into the destination `backups` volume or `BACKUP_DIR`. Preserve each file's original name. The worker must be able to write to the directory and the portal must be able to read the files. Use the [archive permissions above](#schedule-backups). Copying an archive file alone does not add a backup run to the database.

Start and verify the restored stack:

```sh
docker compose up -d --no-build --wait
docker compose ps
```

For a source build, run `docker compose build app backup` in place of `docker compose pull`. Before reconnecting clients, sign in and verify the expected vaults, a retained archive download, and the backup worker. Review account suspensions, device removals, and shared-vault revocations made after the dump and reapply them as needed. Check for a pending portal restore that existed at the dump's point in time. A database restore can also rewind the [terminal history relay](terminal-history.md).

You can also create an on-demand archive directly from PostgreSQL, for example before an upgrade.

```sh
docker compose exec -T db pg_dump -U reachersync -d reachersync -Fc > reachersync.dump
```

## Development checks

With Go 1.27 available, run `go test ./...` and `go vet ./...`. To include the PostgreSQL portal integration test, set `REACHERSYNC_TEST_DATABASE_URL` to a disposable, empty database before running the tests.

## Vault storage quotas

An account can own eight organizations. Its default 1 GiB vault quota includes its personal vault and all vaults in organizations it owns, including retained snapshots. Uploads, restorations, and rotations exceeding this limit return HTTP 507 and roll back. Existing vaults remain readable. Operators can adjust an account’s limit using its PostgreSQL `accounts.vault_quota_bytes` column. Terminal history has its own quota.

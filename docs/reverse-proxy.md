# Reverse proxy, HTTPS and WAF

Put Reacher CM Sync behind an HTTPS reverse proxy on a dedicated hostname. This page covers the routes, client addresses, ready-made Caddy, Traefik, NPMplus and Nginx setups, and an optional web application firewall. Installing the stack is in [self-hosting](self-hosting.md).

## Hostname and routes

Use a dedicated hostname. Point its DNS at your reverse proxy and set the exact public origin in `.env`.

```dotenv
PUBLIC_URL=https://sync.example.com
```

Replace `sync.example.com` in the examples with your hostname. Forward requests at `/` and preserve the original HTTP `Host` header. Set the trusted proxy addresses below and apply your chosen configuration. Then run `docker compose up -d --no-build --wait` from the Sync directory. Check the route with `curl -fsS https://sync.example.com/healthz`.

For Caddy and Traefik, save the examples beside `compose.yaml` and add the chosen override to the end of `COMPOSE_FILE` in `.env`. The proxy and app share a Docker network. The app's host port is removed and the database remains on the default network.

## Reacher Link hub and web app

Two more services answer on the same hostname, under their own paths. Route them before the catch-all route to the app and keep the path prefix (don't strip it):

| Path | Service | Host port (loopback) | Notes |
| --- | --- | --- | --- |
| `/link/` | `link-hub:8080` | `LINK_HUB_PORT`, default 8081 | Only with the `link` profile. WebSocket upgrades, long-lived connections (1 hour read/send timeout or more) |
| `/web/` | `web:8080` | `WEB_APP_PORT`, default 8082 | Only with the `web` profile; see [Web app](web-app.md) |
| everything else | `app:8080` | `HTTP_PORT`, default 8080 | |

Both are optional (see [Choose the parts to run](self-hosting.md#choose-the-parts-to-run)). Each example below routes all three; leave out the paths of parts you don't run. See [Reacher Link](reacher-link.md) for agents and access rules, and `.env.example` for the `LINK_*` and `WEB_APP_*` settings. Check the routes with `curl -fsS https://sync.example.com/link/v1/healthz` and `curl -fsS https://sync.example.com/web/healthz`.

## Stream sync change hints through a proxy

`GET /api/v1/events` is an authenticated Server-Sent Events stream. The upstream
sets `X-Accel-Buffering: no` and sends a heartbeat every 20 seconds. Forward the
authorization header, honor the buffering header or disable buffering for this
route, and allow at least 60 seconds between upstream reads. Preserve the
ordinary API timeouts and upload rules for other routes. Check that the stream
flushes its initial `ready` event before deploying a proxy change. Polling still
works if the proxy or database listener interrupts streaming.


## Preserve per-client login limits

Set `TRUSTED_PROXIES` in `.env` to the comma-separated IP addresses or CIDRs of your reverse proxies as seen by the Sync app. This example trusts a proxy connecting from `172.30.40.2`.

```dotenv
TRUSTED_PROXIES=172.30.40.2
```

Configure the internet-facing proxy to replace incoming `X-Forwarded-For` with the actual client IP. If there are additional trusted proxies between it and Sync, list those addresses too and have each append its connection peer to the header. The app reads the chain from the right and uses the first address outside the trusted ranges. Leave the setting empty for direct connections.

Prefer a fixed IP for each proxy container. Use a CIDR only when every address in that range is reserved for trusted proxies. For a host proxy, use the source address seen inside the app container, which may be a bridge gateway even when the proxy forwards to the host's loopback port. Keep the app port private so requests reach it through the configured proxy.

## Existing reverse proxy on a shared Docker network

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

## Caddy in Docker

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

## Traefik in Docker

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

## NPMplus in a separate Docker stack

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

## Nginx on the host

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

    # Reacher Link hub (link profile)
    location /link/ {
        proxy_pass http://127.0.0.1:8081;
        proxy_http_version 1.1;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection "upgrade";
        proxy_set_header Host $http_host;
        proxy_set_header X-Forwarded-For $remote_addr;
        proxy_read_timeout 1h;
        proxy_send_timeout 1h;
    }

    # Web app (web profile)
    location /web/ {
        proxy_pass http://127.0.0.1:8082;
        proxy_set_header Host $http_host;
        proxy_set_header X-Forwarded-Proto $scheme;
    }
}
```

Leave out the `/link/` and `/web/` locations for parts you don't run, and change their ports if you set `LINK_HUB_PORT` or `WEB_APP_PORT`.

Run `sudo nginx -t` and, if it passes, reload Nginx with `sudo systemctl reload nginx`.

[Nginx reverse proxy documentation](https://nginx.org/en/docs/http/ngx_http_proxy_module.html)

## Web application firewall

Apply these rules to the dedicated Sync HTTPS hostname. Match the normalized, case-sensitive path without the query string. Sync clients use the same hostname for browser sign-in, native API calls, and encrypted uploads.

### Vendor-neutral policy

| Traffic | Rule |
| --- | --- |
| HTTP methods | Forward `GET`, `HEAD`, `POST`, `PUT`, `PATCH`, and `DELETE`. Return `405` for other methods. Sync enforces method support per route. |
| Browser credential submissions | Start with a per-client-IP limit in monitor mode for `POST` to `/sign-in`, `/register`, `/reset-password`, `/account/security/verify`, and `/passkeys/sign-in/verify`. Use 60 requests per minute with a burst of 20 as a starting point. Tune for shared IPs, then enforce with `429`. Sync enforces its own credential limits. |
| Native clients | Keep browser challenges off OAuth token exchange and refresh, mobile redemption, device pairing, `/api/v1/` and the Reacher Link hub under `/link/` (agents and apps are not browsers). Any native rate limits need their own buckets so enrollment polling and token refresh can continue during browser login throttling. |
| Headers and cache | Forward the original host, `Authorization`, conditional request headers such as `If-Match` and `If-None-Match`, and the revision headers in the [API contract](openapi.yaml). Honor Sync's cache controls. |
| Origin and logs | Keep the origin private and use [trusted proxies](#preserve-per-client-login-limits) for client IP handling. Log method, path, status, and rule ID. Omit credentials, cookies, OAuth query values, and request bodies. |

Keep managed rules enabled for regular web and API traffic. Exclude the opaque body from inspection on `PUT` requests matching either of these paths.

```text
^/api/v1/vaults/[^/]+/(bundle|restore)$
^/api/v1/organizations/[^/]+/vaults/[^/]+/(bundle|restore|rotation)$
```

Keep request-size enforcement and independent method, rate, and IP checks on those routes. Sync's `VAULT_MAX_BYTES` defaults to 16 MiB and supports up to 64 MiB. Shared-vault rotation also accepts up to 1 MiB of metadata plus a four-byte length. An 18 MiB proxy cap accommodates the default deployment, and 66 MiB accommodates the maximum. Terminal-history uploads use JSON and have their own 3 MiB application cap. Keep inspecting that route and tune individual fields if testing identifies a false positive.

### NPMplus with CrowdSec AppSec

Start with the [NPMplus proxy host example](#npmplus-in-a-separate-docker-stack). Follow NPMplus's CrowdSec setup if you want AppSec inspection. NPMplus documents a default 10 MiB AppSec request-body limit, below Sync's default vault size. The example uses NPMplus's per-request AppSec switch for the five encrypted upload routes. The Nginx size cap and Sync's authentication and authorization still apply to those requests. [NPMplus CrowdSec setup](https://github.com/ZoeyVid/NPMplus#crowdsec)

1. Append [the HTTP-level declarations](examples/npmplus-http-top.conf) to `/data/custom_nginx/http_top.conf` in the NPMplus data volume. Keep any existing configuration in that file.
2. Paste [the host-level rules](examples/npmplus-proxy-host-advanced.conf) into **Proxy Host → Advanced** for the Sync hostname. Keep CrowdSec AppSec enabled on that host if configured. Use one `client_max_body_size` directive at this scope.
3. Run `docker exec <npmplus-container> nginx -t` to check the configuration before reloading. Confirm NPMplus sees the real client IP if another proxy sits in front of it.
4. Test browser sign-in, passkeys and any configured OIDC provider, QR pairing, token refresh, personal and shared vault uploads, restore, key rotation, and terminal-history sync. Review the Nginx dry-run rate-limit logs, then change `limit_req_dry_run on` to `off` when ready to enforce.

The example uses a 66 MiB host cap. Sync applies its tighter per-route limits at the origin.

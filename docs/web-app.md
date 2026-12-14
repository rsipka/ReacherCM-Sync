# Reacher CM web app (beta)

The web app is Reacher CM in a browser, for when the desktop or phone app is not at hand. It signs in to this Sync server like another device, is approved from a device that already has your vaults (as a new phone is), opens your vaults in the browser with your master password, lets you browse and edit your sessions, and opens SSH, Telnet, RDP and VNC sessions through [Reacher Link](reacher-link.md) agents. The server never sees your vault keys or session passwords. What it can do and how it keeps vaults private is described in the app's [web app guide](https://github.com/rsipka/ReacherCM/blob/main/docs/web-app.md); this page covers running it.

## Run it

The `web` service in `compose.yaml` serves the web app under `/web/` on port 8080 inside the stack (`127.0.0.1:${WEB_APP_PORT:-8082}` on the host). It is off by default; turn it on with the `web` profile, and add `link` for sessions in the browser through [Reacher Link](reacher-link.md):

```dotenv
COMPOSE_PROFILES=link,web
# Optional: follow dev builds of the app as well as stable ones.
WEB_APP_RELEASE=dev
```

Then run `docker compose up -d --wait`. The service needs no database or secrets.

> **Needs a published web build.** The automatic install only works once a Reacher CM app release of the chosen channel carries `reachercm-web.tar.gz`. Releases up to `v26.12.1-dev.9` have none, so until a newer app release is published the service stays *503, being installed*, turns unhealthy after two minutes and `--wait` fails. Until then, [serve your own build](#serve-your-own-build).


### Where the web build comes from

Each Reacher CM app release carries the web app as `reachercm-web.tar.gz`, signed with the app's release key (the key that signs its updates). On first start the `web` service downloads the newest build of the chosen channel from the app's GitHub releases, checks the signature against that key (built in; `WEB_APP_PUBLIC_KEY` overrides it), unpacks it into the `web-app` volume and serves it. Until then it answers *503, being installed*, and `docker compose ps` shows the service as unhealthy once the two-minute start period is over: its health check asks `/web/readyz`, which answers 204 only when a build's `index.html` can be read. `/web/healthz` only says the process runs. It needs outbound HTTPS to `api.github.com`, `github.com` and `objects.githubusercontent.com`.

| `WEB_APP_RELEASE` | Serves |
| --- | --- |
| `stable` (default) | The newest stable app release |
| `dev` | The newest stable or dev release |
| `nightly` | The newest build of any kind |
| `v26.12.1` (a tag) | That release only |
| `off` | Your own build from `WEB_APP_BUILD`, never downloads |

Every `WEB_APP_CHECK_INTERVAL` (default `6h`) it checks for a newer build and installs it; open pages pick it up on their next load. With `WEB_APP_AUTO_UPDATE=false` it only logs that one is available. Check and update by hand:

```sh
docker compose exec web /reachersync web status
docker compose exec web /reachersync web update
```

A build whose signature does not match is refused and the installed one stays. The volume keeps the current build and the one before it.

### Serve your own build

Build the web app from a Reacher CM checkout (`npm ci && npm run web:build`; it needs the tools listed in the app's [web app guide](https://github.com/rsipka/ReacherCM/blob/main/docs/web-app.md#build)), copy `build/web` to the Sync host and point the service at it:

```dotenv
WEB_APP_RELEASE=off
WEB_APP_BUILD=./web
```

`WEB_APP_BUILD` is a host folder that must contain `index.html`. Run `docker compose up -d --wait web`; with `off` the service never downloads or updates by itself, so copy a new build there to update.

### Route it

Route `/web/` on the Sync hostname to `web:8080` (`reachersync-web:8080` on a shared proxy network, `127.0.0.1:8082` from the host); [Reverse proxy, HTTPS and WAF](reverse-proxy.md#reacher-link-hub-and-web-app) has Caddy, Traefik, NPMplus and Nginx examples. Keep the web app on the same hostname as the Sync server: it calls the Sync API and the link hub on its own origin, and the server does not allow other origins. `WEB_APP_URL` changes the path the sign-in returns to when the proxy serves the app elsewhere on the same hostname.

When the `web` profile is on (or `WEB_APP_URL` is set), the portal's sign-in page shows *Open Reacher CM in your browser* and the menu has *Web app*, both linking to the web app. `WEB_APP_LINK=true` or `false` overrides that, for example when the web service runs outside this Compose project.

## Sign-in

The web app signs in with the client ID `reachercm-web` and PKCE, and only returns to `WEB_APP_URL/oauth/callback` (by default `PUBLIC_URL/web/oauth/callback`). Approving it needs portal two-factor authentication or a passkey. The browser shows up under **Devices** as platform *Web* and can be revoked there. If the account later loses its last second factor, the web browser stops working at its next token refresh.

The web app's pages are served with a strict Content Security Policy: scripts, styles and connections only from the same origin, WebAssembly allowed, no framing.

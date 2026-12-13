# Reacher CM web app (beta)

The web app is Reacher CM in a browser, for when the desktop or phone app is not at hand. It signs in to this Sync server like another device, opens your vaults in the browser and connects through [Reacher Link](reacher-link.md) agents. The server never sees your vault keys or session passwords.

It is being built in phases. The first version signs in, is approved from a device that has your vaults (as a new phone is), and lists your sessions read-only. Build it from the Reacher CM repository with `npm run web:build` (output in `build/web`; see its `docs/web-app.md`).

## Run it

The `web` service in `compose.yaml` serves the web build under `/web/` on port 8082. It is off by default; turn it on with the `web` profile, and add `link` for SSH in the browser through [Reacher Link](reacher-link.md):

```dotenv
COMPOSE_PROFILES=link,web
WEB_APP_BUILD=./web
```

Unpack the web build into `WEB_APP_BUILD` (it must contain `index.html`), then run `docker compose up -d --wait`. The service needs no database or secrets.

Route `/web/` on the Sync hostname to `web:8082` (`reachersync-web:8082` on a shared proxy network, `127.0.0.1:8082` from the host); [self-hosting](self-hosting.md#reacher-link-hub-and-web-app) has Caddy, Traefik and NPMplus examples. Keep the web app on the same hostname as the Sync server: it calls the Sync API and the link hub on its own origin, and the server does not allow other origins. `WEB_APP_URL` changes the path the sign-in returns to when the proxy serves the app elsewhere on the same hostname.

## Sign-in

The web app signs in with the client ID `reachercm-web` and PKCE, and only returns to `WEB_APP_URL/oauth/callback` (by default `PUBLIC_URL/web/oauth/callback`). Approving it needs portal two-factor authentication or a passkey. The browser shows up under **Devices** as platform *Web* and can be revoked there. If the account later loses its last second factor, the web browser stops working at its next token refresh.

The web app's pages are served with a strict Content Security Policy: scripts, styles and connections only from the same origin, WebAssembly allowed, no framing.

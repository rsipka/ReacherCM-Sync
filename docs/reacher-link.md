# Reacher Link

Reacher Link lets members of an organization reach machines inside a private network without a VPN or an open inbound port. A small agent, `reacherlink`, runs inside each network and connects outward to the Sync server's link hub. Reacher CM opens a connection through the hub to an agent, and the agent connects to the target machine.

```
Reacher CM ──WSS──► link hub (Sync server) ◄──WSS── reacherlink agent ──TCP──► target
       └──────────── TLS 1.3, pinned to the agent's key ─────────┘
```

- The agent only makes outbound HTTPS connections. Nothing needs to be opened in the network's firewall.
- Each connection needs a pass. The Sync server signs a pass only for a signed-in account that has two-factor authentication or a passkey, is allowed to use that agent, and asks for a target that the agent's rules allow. A pass is valid for 2 minutes and for one connection.
- Reacher CM and the agent talk TLS 1.3 inside the hub connection. The client pins the agent's Ed25519 key, which the server registered when the agent was linked. The hub only sees encrypted bytes and the target named in the pass.
- An agent can be limited to the public addresses it connects from. See [Agent addresses](link-agent-setup.md#agent-addresses).
- The agent checks every pass itself: signature, expiry, reuse, its own rules and whether the account may still use it. It fetches its rules every 30 seconds. When an account loses access, its open connections are closed at the next refresh.

## Set up an agent

Organization owners and admins add agents on an organization's **Reacher Link agents** tab in the portal and install them inside the network: see the step-by-step [Reacher Link agent setup](link-agent-setup.md) guide (portal, packages, binary, Docker, checks and troubleshooting).

## Use an agent

**In Reacher CM:** in a session's *Connect through*, add the *Reacher Link agent* step as the first step and pick one of the agents your organization lets you use (the list shows whether each is online and what it may reach). Proxies or SSH jump hosts can follow it. It works on every session type with *Connect through*, and on database connections and Kubernetes clusters. Older app versions hide a session with this step until they are updated.

**In the [web app](web-app.md):** SSH, Telnet, RDP and VNC sessions connect through an agent, then any SSH jump hosts on the route; a session without one in its route asks which agent to use.

## Run the link hub

The Compose file runs the hub as the `link-hub` service from the app image. It is off by default; turn it on with `COMPOSE_PROFILES=link` in `.env` (add `web` for the web app too) and run `docker compose up -d --wait`. It listens on port 8080 inside the stack, like the app, and binds `127.0.0.1:${LINK_HUB_PORT:-8081}` on the host. It reads the same database and settings key as the app.

Route `/link/` on the Sync hostname to the hub without stripping the prefix, and allow WebSocket upgrades with long-lived connections (1 hour or more). Everything else stays on the app. [Reverse proxy, HTTPS and WAF](reverse-proxy.md#reacher-link-hub-and-web-app) has complete Caddy, Traefik, NPMplus and Nginx setups with the hub and the web app.

If the hub has its own hostname, set `LINK_HUB_URL` in `.env`, for example `LINK_HUB_URL=https://link.example.com/link`. It defaults to `PUBLIC_URL` followed by `/link`. Check the route with `curl -fsS https://sync.example.com/link/v1/healthz`.

## Releases

The agent ships in the same `v*` release as the server: the binaries, the `.deb` and `.rpm` packages and their SBOMs are release assets, the signed apt and dnf repositories are rebuilt from them, and the image is `ghcr.io/rsipka/reachercm-link-agent` with the same version, `latest` and `edge` tags as the app image. The agent has its own build target (`link-agent` in the Dockerfile and `scripts/build-release.sh`), so it can move to its own tag line later without changing how it is built. Nightly builds and an arm64 image are not published yet (the arm64 binary and packages are).

The endpoints and the connect handshake are described in [API](api.md#reacher-link).

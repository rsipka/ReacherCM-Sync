# Reacher Link

Reacher Link lets members of an organization reach machines inside a private network without a VPN or an open inbound port. A small agent, `reacherlink`, runs inside each network and connects outward to the Sync server's link hub. Reacher CM opens a connection through the hub to an agent, and the agent connects to the target machine.

```
Reacher CM ──WSS──► link hub (Sync server) ◄──WSS── reacherlink agent ──TCP──► target
       └──────────── TLS 1.3, pinned to the agent's key ─────────┘
```

- The agent only makes outbound HTTPS connections. Nothing needs to be opened in the network's firewall.
- Each connection needs a pass. The Sync server signs a pass only for a signed-in account that has two-factor authentication or a passkey, is allowed to use that agent, and asks for a target that the agent's rules allow. A pass is valid for 2 minutes and for one connection.
- Reacher CM and the agent talk TLS 1.3 inside the hub connection. The client pins the agent's Ed25519 key, which the server registered when the agent was linked. The hub only sees encrypted bytes and the target named in the pass.
- An agent can be limited to the public addresses it connects from. See [Agent addresses](#agent-addresses).
- The agent checks every pass itself: signature, expiry, reuse, its own rules and whether the account may still use it. It fetches its rules every 30 seconds. When an account loses access, its open connections are closed at the next refresh.

## Add an agent

Organization owners and admins manage agents on the **Reacher Link agents** tab of an organization in the portal. Each agent has its own page with its settings, a new linking code and removal.

1. Open the **Add an agent** tab. Give it a name, a mode, its rules and who may use it.
2. Copy the one-time code from the next page. It is valid for 15 minutes.
3. Run one of the shown commands inside the network.

An organization can have up to 64 agents. **New code** issues a fresh code for an agent that lost its link, which replaces the old key. **Remove** unlinks the agent: it closes its connections, deletes its local state and exits with code 3.

### Modes and rules

| Mode | Reaches | Rule examples |
| --- | --- | --- |
| This host only | Services on the agent's own machine (`127.0.0.1`) | `22`, `5900-5905`, `*` |
| Gateway | Machines on the agent's network | `192.168.10.0/24:22`, `10.0.0.5:3389`, `[fd00::/64]:5900-5905`, `10.1.0.0/16:*`, `*:*` (every address and port) |

Write one rule per line. Text after `#` is a comment. Up to 256 rules are allowed. In gateway mode, a host name target is resolved by the agent, and the agent connects to the resolved address only if a rule allows it. Gateway mode never reaches loopback, link-local, multicast, broadcast or unspecified addresses.

### Agent addresses

**Agent addresses** limits where an agent may connect from: one public IP address or network per line, such as `203.0.113.7` or `198.51.100.0/24`. Leave it empty to allow any address. The Sync server checks it when the agent links and at every rule refresh, and the hub checks it when the agent connects and again every minute. An agent outside its list is refused with `agent_address_not_allowed`. When it is already connected, the hub closes its connections and the agent closes the streams it carries. A one-time code is not used up by a refused attempt. The agent list shows the address each agent last checked in from.

`LINK_AGENT_NETWORKS` in `.env` sets a list that applies to every agent on the server, in the same format with commas between entries. An agent must match both lists.

Both checks see the real client address only through trusted proxies, so set `TRUSTED_PROXIES` as described in [self-hosting](self-hosting.md#preserve-per-client-login-limits). The Compose file passes it to the app and the hub. A proxy in front of the hub can still add its own limits, such as GeoIP rules, but clients connect to the same `/link/` path, so limit only by what fits both agents and the people who use them.

### Access

- **All members** of the organization.
- **Owners and admins**.
- **Selected members**, chosen from the organization's members.

Everyone also needs portal two-factor authentication or a passkey. The audit log records changes to agents and every approved connection with the agent, target host and port.

## Run the agent

The agent comes as a Linux package (apt or dnf repository, or the `.deb` and `.rpm` attached to each release), a Docker image, or a plain binary. All run the same `reacherlink` program.

### Install from the package repository

The packages are for x86-64 and arm64 and install `reacherlink`, a `reacherlink` system user and a hardened `reacherlink.service` that runs as that user. They share the signing key of the Reacher CM app's own package repositories. Use `apt-dev`/`rpm-dev` instead of `apt`/`rpm` to follow pre-releases.

Debian and Ubuntu:

```sh
curl -fsSL https://rsipka.github.io/ReacherCM-Sync/reachercm-packages.asc | sudo gpg --dearmor -o /usr/share/keyrings/reachercm-packages.gpg
echo 'deb [signed-by=/usr/share/keyrings/reachercm-packages.gpg] https://rsipka.github.io/ReacherCM-Sync/apt ./' | sudo tee /etc/apt/sources.list.d/reacher-link-agent.list
sudo apt update && sudo apt install reacher-link-agent
```

Fedora, RHEL and openSUSE (`zypper` instead of `dnf`):

```sh
sudo tee /etc/yum.repos.d/reacher-link-agent.repo <<'REPO'
[reacher-link-agent]
name=Reacher Link agent
baseurl=https://rsipka.github.io/ReacherCM-Sync/rpm
enabled=1
gpgcheck=0
repo_gpgcheck=1
gpgkey=https://rsipka.github.io/ReacherCM-Sync/reachercm-packages.asc
REPO
sudo dnf install reacher-link-agent
```

The repository metadata is signed and lists every package's checksum (`repo_gpgcheck`); the packages themselves are not signed separately.

Then link it: put the server and one-time code from the portal in `/etc/reacherlink/reacherlink.env` and start the service.

```sh
sudoedit /etc/reacherlink/reacherlink.env   # REACHERLINK_SERVER=https://sync.example.com, REACHERLINK_CODE=CODE
sudo systemctl enable --now reacherlink
journalctl -u reacherlink -f
```

The service links on its first start and keeps running; delete the code from the file afterwards. Updates come with the system's own upgrades and restart a running agent. `sudo -u reacherlink reacherlink status` shows the link. When the agent is removed in the portal, the service stops and stays stopped.

### Binary

Binaries for Linux x86-64 and arm64 are attached to each Sync release as `reacherlink-linux-<arch>.tar.gz`.

```sh
printf '%s\n' 'CODE' | sudo reacherlink enroll --server https://sync.example.com
sudo reacherlink run
```

The agent keeps its key and token in `/var/lib/reacherlink/agent.json` (mode `0600`). Set `REACHERLINK_STATE_DIR` to use another directory. `reacherlink status` shows the link and `reacherlink unlink` forgets it.

### Docker

With Docker (x86-64):

```sh
docker run -d --name reacher-link --restart unless-stopped \
  -v reacher-link:/var/lib/reacherlink \
  -e REACHERLINK_SERVER=https://sync.example.com -e REACHERLINK_CODE=CODE \
  ghcr.io/rsipka/reachercm-link-agent:latest
```

`run` links the agent first when `REACHERLINK_SERVER` and `REACHERLINK_CODE` are set and no link exists yet. In host mode, a container's `127.0.0.1` is the container itself, so add `--network host` to reach services on the Docker host.

## Run the link hub

The Compose file runs the hub as the `link-hub` service from the app image. It is off by default; turn it on with `COMPOSE_PROFILES=link` in `.env` (add `web` for the web app too) and run `docker compose up -d --wait`. It listens on port 8080 inside the stack, like the app, and binds `127.0.0.1:${LINK_HUB_PORT:-8081}` on the host. It reads the same database and settings key as the app.

Route `/link/` on the Sync hostname to the hub without stripping the prefix, and allow WebSocket upgrades with long-lived connections. Everything else stays on the app. [Self-hosting](self-hosting.md#reacher-link-hub-and-web-app) has complete Caddy, Traefik and NPMplus setups with the hub and the web app.

Caddy:

```caddyfile
sync.example.com {
    reverse_proxy /link/* link-hub:8080
    reverse_proxy app:8080
}
```

Nginx:

```nginx
location /link/ {
    proxy_pass http://127.0.0.1:8081;
    proxy_http_version 1.1;
    proxy_set_header Upgrade $http_upgrade;
    proxy_set_header Connection "upgrade";
    proxy_set_header Host $http_host;
    proxy_read_timeout 1h;
    proxy_send_timeout 1h;
}
```

Traefik: add a router for the `link-hub` service with ``PathPrefix(`/link/`)`` and a higher priority than the app's router. Traefik passes WebSocket upgrades through by default.

If the hub has its own hostname, set `LINK_HUB_URL` in `.env`, for example `LINK_HUB_URL=https://link.example.com/link`. It defaults to `PUBLIC_URL` followed by `/link`. Check the route with `curl -fsS https://sync.example.com/link/v1/healthz`.

## Releases

The agent ships in the same `v*` release as the server: the binaries and their SBOMs are release assets, and the image is `ghcr.io/rsipka/reachercm-link-agent` with the same tags as the app image. The agent has its own build target (`link-agent` in the Dockerfile and `scripts/build-release.sh`), so it can move to its own tag line later without changing how it is built. Nightly builds and an arm64 image are not published yet.

## API

The [OpenAPI contract](openapi.yaml) describes the Reacher Link endpoints under the `Reacher Link` tag:

- `GET /api/v1/link/agents` lists the agents a device account may use and the hub URL.
- `POST /api/v1/link/passes` signs a pass for one agent and target.
- `POST /api/v1/link/enroll` and `GET /api/v1/link/agent` are used by the agent.

Clients connect to `{hub_url}/v1/connect` with `Authorization: Link-Pass <pass>`, or with the WebSocket subprotocols `reacher-link.v1` and `pass.<pass>` where headers can't be set. Inside the WebSocket they start TLS 1.3 with server name `reacher-link-agent` and ALPN `reacher-link/1`, check that the agent's certificate key equals `agent_public_key`, send `{"pass":"<pass>"}` followed by a newline and read one JSON line: `{"ok":true}` or `{"error":"<code>"}`. After `ok`, the stream carries the target connection.

# Reacher Link agent setup

How to add a Reacher Link agent to a private network, step by step. What Reacher Link is and how it keeps connections private is in [Reacher Link](reacher-link.md).

## Before you start

- The Sync server runs the link hub: `COMPOSE_PROFILES=link` and `/link/` routed through the reverse proxy ([Run the link hub](reacher-link.md#run-the-link-hub)). `curl -fsS https://sync.example.com/link/v1/healthz` answers from outside.
- You are an owner or admin of the organization, with two-factor authentication or a passkey on your account. Everyone who will connect through the agent needs one too.
- A Linux machine inside the network (x86-64 or arm64, or Docker on x86-64) that can make outbound HTTPS connections to the Sync server. Nothing inbound has to be opened.

## 1. Add the agent in the portal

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

Both checks see the real client address only through trusted proxies, so set `TRUSTED_PROXIES` as described in [Reverse proxy, HTTPS and WAF](reverse-proxy.md#preserve-per-client-login-limits). The Compose file passes it to the app and the hub. A proxy in front of the hub can still add its own limits, such as GeoIP rules, but clients connect to the same `/link/` path, so limit only by what fits both agents and the people who use them.

### Access

- **All members** of the organization.
- **Owners and admins**.
- **Selected members**, chosen from the organization's members.

Everyone also needs portal two-factor authentication or a passkey. The audit log records changes to agents and every approved connection with the agent, target host and port.

## 2. Install and link the agent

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

## 3. Check it

- On the machine: `sudo -u reacherlink reacherlink status` (package), `sudo reacherlink status` (binary) or `docker logs reacher-link` shows the agent, server and organization. `journalctl -u reacherlink -f` shows the service log.
- In the portal, the agent list shows the agent online and the address it last checked in from.
- In Reacher CM, add the *Reacher Link agent* step to a session's *Connect through* ([Use an agent](reacher-link.md#use-an-agent)) and connect to a target the rules allow.

## Change, move or remove an agent

- **Rules, access, addresses**: edit the agent in the portal. The agent picks up changes within 30 seconds; open connections of people who lost access are closed.
- **Lost link or new machine**: **New code** in the portal, then link again with that code. This replaces the agent's key.
- **Remove**: **Remove** in the portal closes the agent's connections, deletes its local state and stops it (exit code 3; the service stays stopped). On the machine, `reacherlink unlink` forgets the link, and `apt remove reacher-link-agent` / `dnf remove reacher-link-agent` uninstalls it.
- **Updates**: packages update with the system's upgrades and restart a running agent; pull the image again for Docker; replace the binary otherwise.

## Troubleshooting

| Symptom | Check |
| --- | --- |
| Linking fails | The code is valid for 15 minutes and once; issue a **New code**. The server address must be `https://` and the same as `PUBLIC_URL`. |
| `agent_address_not_allowed` | The machine's public address is outside the agent's **Agent addresses** or the server's `LINK_AGENT_NETWORKS`. Behind a reverse proxy, set `TRUSTED_PROXIES` so the real address is seen. |
| Agent reconnects every minute or so | The proxy closes idle WebSockets after 60 seconds; set read and send timeouts of 1 hour on `/link/` ([proxy setups](reverse-proxy.md#reacher-link-hub-and-web-app)). |
| Agent online but a connection is refused | The target is outside the agent's rules, the user is not in its access list, or the account has no second factor. Gateway mode never reaches loopback or link-local addresses; use *This host only* for services on the agent's machine. |

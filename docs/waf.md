# Protect Reacher CM Sync with a WAF

Apply these rules to the dedicated Sync HTTPS hostname. Match the normalized, case-sensitive path without the query string. Sync clients use the same hostname for browser sign-in, native API calls, and encrypted uploads.

## Vendor-neutral policy

| Traffic | Rule |
| --- | --- |
| HTTP methods | Forward `GET`, `HEAD`, `POST`, `PUT`, `PATCH`, and `DELETE`. Return `405` for other methods. Sync enforces method support per route. |
| Browser credential submissions | Start with a per-client-IP limit in monitor mode for `POST` to `/sign-in`, `/register`, `/reset-password`, `/account/security/verify`, and `/passkeys/sign-in/verify`. Use 60 requests per minute with a burst of 20 as a starting point. Tune for shared IPs, then enforce with `429`. Sync enforces its own credential limits. |
| Native clients | Keep browser challenges off OAuth token exchange and refresh, mobile redemption, device pairing, and `/api/v1/`. Any native rate limits need their own buckets so enrollment polling and token refresh can continue during browser login throttling. |
| Headers and cache | Forward the original host, `Authorization`, conditional request headers such as `If-Match` and `If-None-Match`, and the revision headers in the [API contract](openapi.yaml). Honor Sync's cache controls. |
| Origin and logs | Keep the origin private and use [trusted proxies](self-hosting.md#preserve-per-client-login-limits) for client IP handling. Log method, path, status, and rule ID. Omit credentials, cookies, OAuth query values, and request bodies. |

Keep managed rules enabled for regular web and API traffic. Exclude the opaque body from inspection on `PUT` requests matching either of these paths.

```text
^/api/v1/vaults/[^/]+/(bundle|restore)$
^/api/v1/organizations/[^/]+/vaults/[^/]+/(bundle|restore|rotation)$
```

Keep request-size enforcement and independent method, rate, and IP checks on those routes. Sync's `VAULT_MAX_BYTES` defaults to 16 MiB and supports up to 64 MiB. Shared-vault rotation also accepts up to 1 MiB of metadata plus a four-byte length. An 18 MiB proxy cap accommodates the default deployment, and 66 MiB accommodates the maximum. Terminal-history uploads use JSON and have their own 3 MiB application cap. Keep inspecting that route and tune individual fields if testing identifies a false positive.

## NPMplus with CrowdSec AppSec

Start with the [NPMplus proxy host example](self-hosting.md#npmplus-in-a-separate-docker-stack). Follow NPMplus's CrowdSec setup if you want AppSec inspection. NPMplus documents a default 10 MiB AppSec request-body limit, below Sync's default vault size. The example uses NPMplus's per-request AppSec switch for the five encrypted upload routes. The Nginx size cap and Sync's authentication and authorization still apply to those requests. [NPMplus CrowdSec setup](https://github.com/ZoeyVid/NPMplus#crowdsec)

1. Append [the HTTP-level declarations](examples/npmplus-http-top.conf) to `/data/custom_nginx/http_top.conf` in the NPMplus data volume. Keep any existing configuration in that file.
2. Paste [the host-level rules](examples/npmplus-proxy-host-advanced.conf) into **Proxy Host → Advanced** for the Sync hostname. Keep CrowdSec AppSec enabled on that host if configured. Use one `client_max_body_size` directive at this scope.
3. Run `docker exec <npmplus-container> nginx -t` to check the configuration before reloading. Confirm NPMplus sees the real client IP if another proxy sits in front of it.
4. Test browser sign-in, passkeys and any configured OIDC provider, QR pairing, token refresh, personal and shared vault uploads, restore, key rotation, and terminal-history sync. Review the Nginx dry-run rate-limit logs, then change `limit_req_dry_run on` to `off` when ready to enforce.

The example uses a 66 MiB host cap. Sync applies its tighter per-route limits at the origin.

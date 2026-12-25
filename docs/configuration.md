# Configuration

All settings are environment variables, set in `.env` for Compose. `SECRET_KEY`, `CONFIG_USER` and `CONFIG_PASS` are required; Compose also requires `REDIS_PASSWORD`.

## Core & security

| Variable | Description | Default |
|----------|-------------|---------|
| `SECRET_KEY` | **Required** signing key for administrator sessions; generate at least 32 random bytes | None |
| `SEO_ENABLED` | Enable SEO optimizations and dynamic metadata | `false` |
| `SEO_DOMAIN` | Canonical domain for SEO indexing | - |
| `ALLOWED_DOMAIN` | Domain the dashboard is reached at, including its subdomains. When set, requests for any other domain get HTTP 403; IP addresses and names without a dot, such as `localhost`, keep working. Set it on every install; `whois.localhost` fits one that is only used locally | - (every host name is accepted) |
| `WS_SKIP_ORIGIN_CHECK` | Completely disable WebSocket origin validation | `false` |
| `MAX_WS_CONNECTIONS` | Process-wide WebSocket connection ceiling | `128` |
| `MAX_WS_CONNECTIONS_PER_IP` | Per-client WebSocket connection ceiling; must not exceed the global ceiling | `8` |
| `CONFIG_USER` | Administrator username; must be changed in production | `admin` outside Compose |
| `CONFIG_PASS` | Administrator passcode; minimum 12 characters in production | `admin` outside Compose |
| `ENVIRONMENT` | Runtime environment; Compose defaults to restrictive `production` behavior | `production` in Compose and the container image; `development` for a bare binary |
| `SESSION_COOKIE_SECURE` | Send administrator cookies only over HTTPS; local HTTP Compose explicitly sets this false | `true` in production outside Compose |
| `ALLOW_DEV_CORS` | Force-allow wildcard CORS even in non-development environment | `false` |
| `CORS_ORIGINS` | Comma-separated cross-origin clients; same-origin use needs no entry | Empty |
| `TRUSTED_IPS` | CSV of IPs/CIDRs allowed to access `/metrics`; widen only to your Prometheus scraper, because NAT or ingress can make external clients appear private | `127.0.0.1,::1` |
| `TRUSTED_PROXIES` | CSV of proxy IP/CIDR ranges allowed to supply client-IP headers | `127.0.0.1/32,::1/128` |
| `TRUST_PROXY` | Trust `X-Forwarded-For` headers; enable only behind a trusted proxy | `false` |
| `USE_CLOUDFLARE` | Use `CF-Connecting-IP` for client identification | `false` |
| `ALLOW_PRIVATE_IPS` | Permit diagnostics against RFC1918/ULA private ranges | `false` |
| `ALLOW_LOOPBACK_IPS` | Separately permit loopback targets (development only) | `false` |
| `ALLOW_LINK_LOCAL_IPS` | Separately permit link-local targets, including metadata ranges | `false` |
| `SCANS_REQUIRE_LOGIN` | Require administrator login for the port scanner, ping, and traceroute; recommended when the dashboard is reachable beyond loopback | `false` |


## MCP server

`/mcp` serves the diagnostics to AI assistants over the [Model Context Protocol](https://modelcontextprotocol.io) (streamable HTTP, stateless). It is off unless a token is set; clients send `Authorization: Bearer <token>`.

| Variable | Description | Default |
|----------|-------------|---------|
| `MCP_READ_TOKEN` | Grants the read tools: `lookup`, `dns_lookup`, `domain_checks`, `dns_history`, `mac_lookup`, `list_monitored`. At least 32 characters. | - |
| `MCP_WRITE_TOKEN` | Grants the read tools plus `monitor_add` and `monitor_remove`. At least 32 characters, different from the read token. | - |

```json
{ "mcpServers": { "whois": { "type": "http", "url": "https://whois.example.com/mcp",
  "headers": { "Authorization": "Bearer <MCP_READ_TOKEN>" } } } }
```

> [!WARNING]
> Tool results contain text written by third parties (WHOIS records, HTTP headers, page titles and meta tags), and that text reaches the AI provider of the MCP client. A crafted page could try to steer the assistant (prompt injection). Hand out the write token only to clients you trust.


## Microsoft Entra ID sign-in

Optional single sign-on for the administrator area, next to the password login. Register a single-tenant app in Entra ID, add the redirect URL, create an App Role (default value `Whois.Admin`) and assign it to the people who may administer whois. Every whois session is a full administrator, so users without that role are refused.

| Variable | Description | Default |
|----------|-------------|---------|
| `ENTRA_ENABLED` | Show **Sign in with Microsoft** and enable `/auth/entra/*` | `false` |
| `ENTRA_TENANT_ID` / `ENTRA_CLIENT_ID` | App registration; the tenant is checked on every login | - |
| `ENTRA_CLIENT_SECRET_FILE` | Path to a mounted file holding the client secret (never in env) | `/run/secrets/entra_client_secret` in Compose |
| `ENTRA_REDIRECT_URL` | Must match the registration, e.g. `https://host/auth/entra/callback`; HTTPS in production | - |
| `ENTRA_ADMIN_APP_ROLE` | App Role value required to sign in | `Whois.Admin` |
| `ENTRA_SCOPES` | Requested scopes | `openid profile email` |
| `ENTRA_AUTHORITY` | Sign-in endpoint, HTTPS only; change it only for a national cloud, e.g. `https://login.microsoftonline.us` | `https://login.microsoftonline.com` |

With Compose, set the `ENTRA_*` values in `.env` and mount the secret through a `docker-compose.override.yml` (picked up automatically by `docker compose up`; add `-f` for the GHCR file):

```yaml
services:
  web:
    secrets: [entra_client_secret]   # appears at /run/secrets/entra_client_secret
secrets:
  entra_client_secret:
    file: ./secrets/entra_client_secret   # secrets/ is git- and docker-ignored
```

The container runs as UID 100, so give it read access without making the file world-readable (Linux):

```bash
mkdir -p secrets && printf '%s' '<client secret>' > secrets/entra_client_secret
sudo chown 100 secrets/entra_client_secret && sudo chmod 0400 secrets/entra_client_secret
```

The flow uses PKCE, state and nonce, and checks issuer, audience, tenant, expiry and the App Role. As OIDC Core 3.1.3.7 allows, the ID token signature is not checked, because the token comes directly from Microsoft's token endpoint over TLS.

## DNS, networking & Redis

| Variable | Description | Default |
|----------|-------------|---------|
| `DNS_SERVERS` | CSV of DoH resolvers used for multi-vector lookups. Visitors see their answers, so prefer public resolvers. Private addresses appear as `internal address` when the resolver has an internal IP address, a name without a dot, or an ending such as `.internal`, `.lan` or `.local`; answers of any other resolver, and internal names and texts, are shown in full | `Cloudflare, Google, Quad9` |
| `BOOTSTRAP_DNS` | DNS used to resolve the hostnames of DoH providers | `1.1.1.1, 9.9.9.9` |
| `DNS_MAX_ATTEMPTS` | Resolver attempts before returning an error; unhealthy resolvers receive a short cooldown | `3` |
| `DNS_HISTORY_MAX_TARGETS` | Maximum target histories retained in Redis | `1000` |
| `DNS_HISTORY_TTL_HOURS` | Retention window for per-target DNS history; the history of a monitored target is kept until the target is removed | `720` |
| `MAX_TARGET_CONCURRENCY` | Maximum target diagnostic chains running at once; one client gets at most half (at least one), so raise it to speed up bulk lookups, and keep `MAX_SERVICE_CONCURRENCY` at least twice as high so that bulk port scans are not refused | `4` |
| `MAX_SERVICE_CONCURRENCY` | Maximum individual diagnostic services running at once; one client gets at most half (at least one) | `12` |
| `PORT_SCAN_CONCURRENCY` | TCP scan worker count | `32` |
| `PORT_SCAN_MAX_PORTS` | Maximum ports accepted in one scan | `1024` |
| `PORT` | Local port the web server listens on | `5000` |
| `WHOIS_BIND_ADDRESS` | Host address used by Compose's published HTTP port | `127.0.0.1` |
| `WHOIS_PORT` | Host port published by Compose | `14400` |
| `REDIS_HOST` | Hostname of the Redis server | `localhost` |
| `REDIS_PORT` | Port of the Redis server | `6379` |
| `REDIS_PASSWORD` | Redis AUTH password; Compose also applies it to the bundled Redis with `--requirepass` | Required by Compose |
| `REDIS_MAXMEMORY` | Redis data-memory ceiling beneath the container limit | `192mb` |
| `REDIS_MAXMEMORY_POLICY` | Eviction policy after the Redis memory ceiling is reached; `volatile-lru` evicts only keys with a TTL, so the monitored-target list with its DNS history, administrator sessions and login lockouts survive; the history of other targets can be evicted early | `volatile-lru` |


## Diagnostic features

| Variable | Description | Default |
|----------|-------------|---------|
| `ENABLE_GEO` | Enable local GeoIP city/location lookups when a database is installed | `true` |
| `AUTO_UPDATE_DATABASES` | Download and periodically refresh GeoIP/OUI databases; set to `false` for offline startup | `true` |
| `ENABLE_DNS` | Enable DNS lookups for visitors, including the DNS tool, subdomain discovery and the DNS trace. The nightly check of monitored targets still uses DNS | `true` |
| `ENABLE_WHOIS` | Enable WHOIS and RDAP data retrieval | `true` |
| `ENABLE_SSL` | Enable SSL/TLS certificate analysis | `true` |
| `ENABLE_HTTP` | Enable HTTP security header inspection | `true` |
| `ENABLE_CT` | Enable Certificate Transparency log discovery | `true` |


## External API keys

| Variable | Description | Default |
|----------|-------------|---------|
| `MAXMIND_ACCOUNT_ID` | MaxMind Account ID; required together with the license key | - |
| `MAXMIND_LICENSE_KEY` | MaxMind License Key; required together with the account ID | - |


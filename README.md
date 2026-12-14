<p align="center">
  <img src=".github/assets/readme-hero.svg?v=2" width="100%" alt="WHOIS: a network diagnostics and discovery console. One target fans out to RDAP/WHOIS, DNS, TLS, HTTP, Certificate Transparency, GeoIP, port scan and subnet modules, streamed live over WebSocket.">
</p>

<p align="center">
  <a href="https://github.com/arumes31/whois/actions/workflows/go-ci.yml?query=branch%3Amain"><img src="https://github.com/arumes31/whois/actions/workflows/go-ci.yml/badge.svg?branch=main" alt="Go-CI"></a>
  <a href="https://github.com/arumes31/whois/actions/workflows/docker-publish.yml?query=branch%3Amain"><img src="https://github.com/arumes31/whois/actions/workflows/docker-publish.yml/badge.svg?branch=main" alt="Build and Publish Docker Image"></a>
  <a href="https://github.com/arumes31/whois/actions/workflows/security-scan.yml?query=branch%3Amain"><img src="https://github.com/arumes31/whois/actions/workflows/security-scan.yml/badge.svg?branch=main" alt="Daily Security Scan"></a>
  <a href="https://go.dev/"><img src="https://img.shields.io/github/go-mod/go-version/arumes31/whois/main?label=Go" alt="Go Version"></a>
  <a href="https://opensource.org/licenses/MIT"><img src="https://img.shields.io/badge/License-MIT-yellow.svg" alt="License: MIT"></a>
  <a href="https://github.com/arumes31/whois/issues"><img src="https://img.shields.io/github/issues/arumes31/whois" alt="Issues"></a>
  <a href="https://github.com/arumes31/whois/commits/main"><img src="https://img.shields.io/github/last-commit/arumes31/whois/main" alt="Last Commit"></a>
</p>

<p align="center">
  <a href="#-getting-started">Getting started</a> ·
  <a href="#-key-features">Features</a> ·
  <a href="#%EF%B8%8F-project-architecture">Architecture</a> ·
  <a href="#-security">Security</a> ·
  <a href="#-development-workflow">Workflow</a> ·
  <a href="#-testing">Testing</a>
</p>

## WHOIS: network diagnostics console

**WHOIS** is a self-hosted network diagnostic dashboard. Paste a domain, URL, IP or CIDR and it runs WHOIS/RDAP, DNS, HTTP/TLS inspection, GeoIP, Certificate Transparency discovery and port scanning in parallel, then streams each result to the browser as soon as it finishes. A Go service does the work, Redis keeps the state, and every UI asset is served locally.

## 🧱 Technology stack

| Layer | Technologies |
|---|---|
| **Backend** | Go 1.27.5, Echo v5.4.7, gorilla/websocket, Zap logging, robfig/cron |
| **Diagnostics** | miekg/dns (DoH, UDP, TCP), openrdap + likexian/whois, `crypto/tls` + OCSP, GeoIP2 reader 2.5.0, ICMP ping and traceroute |
| **Frontend** | Vanilla ES modules, custom phosphor design system, Chart.js 4.5.1 (vendored), locally hosted fonts |
| **Storage** | Redis 8.12.2 (go-redis v9.24): bounded DNS history, caches, login throttling, revocable admin sessions |
| **Tooling** | Docker (Alpine 3.25.0 runtime), GitHub Actions, golangci-lint v2, govulncheck, Node 26 for the asset build |

## 🏗️ Project architecture

```mermaid
graph TD
    User((User)) -->|WebSocket / Fetch| FE[Frontend: ES Modules / Phosphor UI]
    subgraph "Go Diagnostic Engine (Echo Framework)"
        FE -->|Requests| Handler[Echo API Handlers]
        Handler -->|Concurrent Execution| Svc[Service Layer]
        Svc -->|DoH / UDP| DNS[DNS Service]
        Svc -->|RDAP / P43| WHOIS[WHOIS Service]
        Svc -->|HTTPS| CT[CT Log Service]
        Svc -->|TCP| Scan[Scanner Service]
        Svc -->|GeoIP| Geo[GeoIP Service]
    end
    Svc -->|Store History| Cache[Redis Storage]
    Scheduler[Cron Scheduler] -->|Periodic Tasks| Svc
```


- **One process, two stores.** A single Go binary serves the UI, the HTTP API and the `/ws` stream. Redis holds everything that must survive a restart.
- **Fan-out with limits.** Each target runs its modules in parallel goroutines bound to the request `context.Context`, under separate ceilings for concurrent targets, services and port-scan workers.
- **Validated egress.** Every connection to a user-supplied target (and to WHOIS/RDAP referral servers) resolves the host once, checks each address against the private/loopback/link-local/reserved policy, then dials that pinned address, so redirects and DNS rebinding cannot reach an internal network. Requests to the fixed CT, DoH, MaxMind and OUI endpoints use ordinary HTTPS clients.
- **DNS over HTTPS.** Queries are load-balanced across Cloudflare, Google and Quad9, with failover and short cooldowns for resolvers that fail.

<a id="diagnostic-behavior"></a>
<details>
<summary><b>Diagnostic behavior in detail</b>: subnets, RDAP, DNS evidence, TLS/HTTP checks</summary>

<br>

Target classification, TLS/HTTP inspection, DNS failover and port scanning are performed directly by the application and do not require a paid intelligence provider. GeoIP, CT, WHOIS/RDAP and configured public DNS resolvers remain optional external data sources.

**Subnets.** Use **Quick tools → Subnet calculator** or enter a CIDR directly in the target queue, for example `192.168.1.129/24` or `2001:db8::1/64`. The server calculates the network, final address and exact decimal address count locally, even when no modules are selected. IPv4 also reports masks and usable hosts, with both endpoints usable for `/31` and a single host for `/32`; these prefixes have no broadcast field. IPv6 counts remain exact through `/0` and do not use IPv4 broadcast or usable-host conventions. Results and exports preserve the input address and normalized network. No provider or DNS query is needed for a subnet calculation.

**Registration.** Lookups query RDAP first and fall back to WHOIS when RDAP is unavailable or unsupported. Domain results retain registrar, dates, statuses, nameservers and registry DNSSEC declarations. IP results show allocation ranges, network names, organizations and available abuse contacts separately from domain fields. Results include their protocol source, retrieval time and a registry response link when available; raw registration evidence remains expandable. A registry DNSSEC declaration is not a live DNSSEC validation, and an allocation's country is not the IP's physical location. Registration queries for subdomains use the ICANN registration boundary, including private hosting suffixes and internationalized names, while preserving the original diagnostic target.

**Scan states.** Scan results distinguish server-policy blocks, profile-only targets and modules that do not apply to an IP address. Those states do not claim a clean diagnostic run.

**DNS evidence.** DNS results preserve the `.` target in Null MX and unavailable SRV records; a single `0 .` MX means the domain does not accept email, while a Null MX mixed with other MX records is flagged as an invalid mail policy. DNS responses retain the existing record arrays and add `dns_details` for each requested type: answer, NXDOMAIN, NODATA or error, plus resolver, transport, observation time, record owners and TTLs. Partial failures remain visible and prevent aggregate caching; successful profiles are cached only within their shortest remaining positive or negative TTL. DNS change history records only complete successful lookup snapshots, so partial failures are not stored as record removals; the live results and exports retain failure evidence. TTLs describe the observation time, and DNSSEC record presence does not imply validation.

**GeoIP, TLS and HTTP.** GeoIP results identify the actual resolved IP and distinguish missing coordinates from valid zero coordinates. TLS results include DNS and IP certificate identities and separate reported OCSP status, signer authorization and response freshness. HTTP checks evaluate effective script policies and enforced CSP framing protection.

**Lookup databases and isolation.** Automatic GeoIP/OUI downloads and periodic updates are enabled by default. Set `AUTO_UPDATE_DATABASES=false` for offline startup and pre-populate the persistent lookup-data volume. An existing explicit `false` remains effective after upgrading. MaxMind downloads require both account variables and use HTTP Basic Authentication exclusively against MaxMind's HTTPS download endpoint; credentials are never placed in a URL or forwarded across redirects. There is no unauthenticated third-party GeoIP mirror fallback. For a more isolated deployment, also disable unneeded external-source feature flags and point DNS settings at internal resolvers. Target resolution and reverse DNS use the system resolver of the host or container, not `DNS_SERVERS`, so configure that resolver as well.

</details>

## 🚀 Getting started

**Prerequisites:** Docker with Compose v2. (Go 1.27.5 and Node 26 only if you build outside Docker.)

Compose refuses to start until you set the administrator credentials and the session-signing key.

```bash
cp .env.example .env
openssl rand -hex 32  # use this output for SECRET_KEY
openssl rand -hex 24  # use this output for CONFIG_PASS
# Edit .env and set CONFIG_USER, CONFIG_PASS, and SECRET_KEY.

docker compose config
docker compose up -d --build
```

Open **http://localhost:14400**. To run the published image instead of building it, see [Run the published GHCR image](#run-the-published-ghcr-image).

### Configuration

All settings are environment variables, set in `.env` for Compose. Only `SECRET_KEY`, `CONFIG_USER` and `CONFIG_PASS` are required.

<details>
<summary><b>🛡️ Core & security</b></summary>

| Variable | Description | Default |
|----------|-------------|---------|
| `SECRET_KEY` | **Required** signing key for administrator sessions; generate at least 32 random bytes | None |
| `SEO_ENABLED` | Enable SEO optimizations and dynamic metadata | `false` |
| `SEO_DOMAIN` | Canonical domain for SEO indexing | - |
| `ALLOWED_DOMAIN` | Base domain allowed for WebSocket connections | - |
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

</details>

<details>
<summary><b>🤖 MCP server</b></summary>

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

</details>

<details>
<summary><b>🔑 Microsoft Entra ID sign-in</b></summary>

Optional single sign-on for the administrator area, next to the password login. Register a single-tenant app in Entra ID, add the redirect URL, create an App Role (default value `Whois.Admin`) and assign it to the people who may administer whois. Every whois session is a full administrator, so users without that role are refused.

| Variable | Description | Default |
|----------|-------------|---------|
| `ENTRA_ENABLED` | Show **Sign in with Microsoft** and enable `/auth/entra/*` | `false` |
| `ENTRA_TENANT_ID` / `ENTRA_CLIENT_ID` | App registration; the tenant is checked on every login | - |
| `ENTRA_CLIENT_SECRET_FILE` | Path to a mounted file holding the client secret (never in env) | - |
| `ENTRA_REDIRECT_URL` | Must match the registration, e.g. `https://host/auth/entra/callback`; HTTPS in production | - |
| `ENTRA_ADMIN_APP_ROLE` | App Role value required to sign in | `Whois.Admin` |
| `ENTRA_SCOPES` | Requested scopes | `openid profile email` |

With Compose, set the `ENTRA_*` values in `.env` and mount the secret through a `docker-compose.override.yml` (picked up automatically by `docker compose up`; add `-f` for the GHCR file):

```yaml
services:
  web:
    secrets: [entra_client_secret]   # appears at /run/secrets/entra_client_secret
secrets:
  entra_client_secret:
    file: ./entra_client_secret.txt
```

The flow uses PKCE, state and nonce, and checks issuer, audience, tenant, expiry and the App Role. As OIDC Core 3.1.3.7 allows, the ID token signature is not checked, because the token comes directly from Microsoft's token endpoint over TLS.

</details>

<details>
<summary><b>📡 DNS, networking & Redis</b></summary>

| Variable | Description | Default |
|----------|-------------|---------|
| `DNS_SERVERS` | CSV of DoH resolvers used for multi-vector lookups | `Cloudflare, Google, Quad9` |
| `BOOTSTRAP_DNS` | DNS used to resolve the hostnames of DoH providers | `1.1.1.1, 9.9.9.9` |
| `DNS_MAX_ATTEMPTS` | Resolver attempts before returning an error; unhealthy resolvers receive a short cooldown | `3` |
| `DNS_HISTORY_MAX_TARGETS` | Maximum target histories retained in Redis | `1000` |
| `DNS_HISTORY_TTL_HOURS` | Retention window for per-target DNS history | `720` |
| `MAX_TARGET_CONCURRENCY` | Maximum target diagnostic chains running at once | `4` |
| `MAX_SERVICE_CONCURRENCY` | Maximum individual diagnostic services running at once | `12` |
| `PORT_SCAN_CONCURRENCY` | TCP scan worker count | `32` |
| `PORT_SCAN_MAX_PORTS` | Maximum ports accepted in one scan | `1024` |
| `PORT` | Local port the web server listens on | `5000` |
| `WHOIS_BIND_ADDRESS` | Host address used by Compose's published HTTP port | `127.0.0.1` |
| `WHOIS_PORT` | Host port published by Compose | `14400` |
| `REDIS_HOST` | Hostname of the Redis server | `localhost` |
| `REDIS_PORT` | Port of the Redis server | `6379` |
| `REDIS_PASSWORD` | Redis AUTH password; Compose also applies it to the bundled Redis with `--requirepass` | Empty (no AUTH) |
| `REDIS_MAXMEMORY` | Redis data-memory ceiling beneath the container limit | `192mb` |
| `REDIS_MAXMEMORY_POLICY` | Eviction policy after the Redis memory ceiling is reached | `allkeys-lru` |

</details>

<details>
<summary><b>🔍 Diagnostic features</b></summary>

| Variable | Description | Default |
|----------|-------------|---------|
| `ENABLE_GEO` | Enable local GeoIP city/location lookups when a database is installed | `true` |
| `AUTO_UPDATE_DATABASES` | Download and periodically refresh GeoIP/OUI databases; set to `false` for offline startup | `true` |
| `ENABLE_DNS` | Enable authoritative DNS record retrieval | `true` |
| `ENABLE_WHOIS` | Enable WHOIS and RDAP data retrieval | `true` |
| `ENABLE_SSL` | Enable SSL/TLS certificate analysis | `true` |
| `ENABLE_HTTP` | Enable HTTP security header inspection | `true` |
| `ENABLE_CT` | Enable Certificate Transparency log discovery | `true` |

</details>

<details>
<summary><b>🌍 External API keys</b></summary>

| Variable | Description | Default |
|----------|-------------|---------|
| `MAXMIND_ACCOUNT_ID` | MaxMind Account ID; required together with the license key | - |
| `MAXMIND_LICENSE_KEY` | MaxMind License Key; required together with the account ID | - |

</details>

### Operations

<details>
<summary><b>Deployment, GHCR image, health checks and reverse proxy</b></summary>

<br>

#### Deployment defaults

Compose binds port 14400 to `127.0.0.1` by default and runs both services with read-only root filesystems, bounded process counts, and writable named volumes only for application data. Set `WHOIS_BIND_ADDRESS` only when remote access is intentional.

> [!IMPORTANT]
> Local Compose uses plain HTTP, so `.env.example` sets `SESSION_COOKIE_SECURE=false`. When the browser reaches the application through an HTTPS reverse proxy, set `SESSION_COOKIE_SECURE=true` so the browser never sends the administrator session cookie over plain HTTP. Plain HTTP administration should remain limited to a trusted loopback workstation.

Configuration login attempts are limited to a burst of 5 per client IP (refilling at 5 per minute), and a client is refused for 15 minutes after 10 failed logins. Failed attempts are logged with the client IP. Administrator sessions use signed cookies plus expiring Redis allowlist records. Logout deletes the server-side record, so a copied cookie cannot be replayed afterward. Configuration login and protected configuration routes fail closed with HTTP 503 when Redis is unavailable. Upgrading from a version with stateless sessions requires administrators to sign in again.

#### Run the published GHCR image

The local and GHCR definitions both inherit their hardened runtime contract from `docker-compose.common.yml`. The GHCR leaf never inherits the local `build` rule, so the rendered published-image configuration is image-only while retaining identical Redis, security, feature, and concurrency settings.

```bash
cp .env.example .env
# Set CONFIG_USER, CONFIG_PASS, and SECRET_KEY in .env as shown above.
docker compose -f docker-compose.ghcr.yml config
docker compose -f docker-compose.ghcr.yml pull
docker compose -f docker-compose.ghcr.yml up -d --no-build
```

Published `latest`, release, and commit-SHA tags are assembled only after the full reusable Go CI gate and both architecture builds pass. Each architecture is pushed without a staging tag, verified and scanned by immutable digest, then the final manifest is checked for the exact `linux/amd64` and `linux/arm64` digests. The verifier also requires an SPDX SBOM and SLSA provenance attestation that explicitly references each platform digest.

#### Health checks, logs and data

`GET /livez` reports process liveness and is used by Docker. `GET /readyz` is dependency-aware: it returns HTTP 200 when Redis is connected and HTTP 503 when Redis is unavailable. `GET /health` remains a backward-compatible readiness alias.

```bash
curl --fail http://localhost:14400/livez
curl --fail http://localhost:14400/readyz
docker compose ps
docker compose logs -f web redis
```

> [!WARNING]
> The `whois_data` and `redis_data` named volumes contain downloaded lookup data and application history. Back them up before upgrades that remove or recreate volumes. `docker compose down` preserves them; `docker compose down --volumes` deletes them.

Redis is bounded to 192 MiB with `allkeys-lru` eviction by default, below the 256 MiB container limit. Override `REDIS_MAXMEMORY` or `REDIS_MAXMEMORY_POLICY` only after accounting for Redis overhead and the container memory limit.

#### Reverse proxy (Nginx)

Behind Nginx, you **must** forward the WebSocket headers:

```nginx
location / {
    proxy_pass http://localhost:14400;
    proxy_http_version 1.1;
    proxy_set_header Upgrade $http_upgrade;
    proxy_set_header Connection "upgrade";
    proxy_set_header Host $host;
    proxy_set_header X-Real-IP $remote_addr;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    proxy_set_header X-Forwarded-Proto $scheme;
    proxy_set_header X-Forwarded-Host $host;
}
```

Leave `TRUST_PROXY=false` when port 14400 is reachable directly. Enable it only when clients cannot bypass the reverse proxy, and set `TRUSTED_PROXIES` to that proxy's exact IP/CIDR ranges. Forwarded client-IP headers affect access controls such as `/metrics`. Set `ALLOWED_DOMAIN` to the public hostname and keep `WS_SKIP_ORIGIN_CHECK=false`.

</details>

## 📁 Project structure

```text
cmd/server/         entry point: routes, middleware, security headers, shutdown
internal/config/    environment parsing and production safety checks
internal/handler/   HTTP and WebSocket handlers, sessions, login throttling
internal/service/   diagnostics: DNS, WHOIS/RDAP, TLS, HTTP, CT, GeoIP, scanner, monitor
internal/storage/   Redis access: history, caches, sessions, counters
internal/utils/     target normalization, IP policy, validated dialing, logging
internal/model/     shared result types
templates/          server-rendered HTML (html/template, auto-escaped)
static/             CSS, ES modules, fonts and the vendored Chart.js bundle
scripts/            asset build, asset contract checks and frontend tests
.github/workflows/  CI, image publishing, CodeQL, secret and dependency scans
```

## ✨ Key features

| | Capability | Details |
|---|---|---|
| 🔍 | **Multi-vector lookup** | WHOIS/RDAP, DNS (A, AAAA, MX, NS, TXT, SPF, DMARC), and local GeoIP location data when a database is installed. |
| 🌐 | **Subdomain discovery** | Certificate Transparency logs (Certspotter primary, crt.sh fallback), streamed incrementally. |
| 🛡️ | **Port scanner** | Open-port detection and service banner grabbing, with optional login enforcement. |
| 🧭 | **Provider-free target intelligence** | Normalizes pasted URLs, detects domains/IPv4/IPv6/CIDRs, classifies private, reserved, documentation, CGNAT and bogon ranges, and performs reverse DNS locally. |
| 🔐 | **TLS & HTTP posture** | Certificate chains, SANs, fingerprints, supported TLS versions, OCSP stapling, redirects, timings, cookies, CORS, security headers and well-known policy files. |
| 🧱 | **Site fingerprint** | Firewall/CDN detection (Cloudflare, Akamai, Imperva, …), inferred tech stack, Open Graph/Twitter tags, favicon, internal/external link counts and sitemap.xml, all from the HTTP probe the app already makes. |
| 🔏 | **DNSSEC chain & block lists** | Checks that the parent DS matches a published DNSKEY (RRSIGs are not verified), and asks 10 public filtering resolvers (Quad9, Cloudflare, AdGuard, CleanBrowsing, OpenDNS, DNS4EU, Control D) whether they block the domain. No API keys. |
| 🧮 | **Subnet calculator** | Exact IPv4 and IPv6 network math computed on the server, with no DNS or provider queries. |
| 📡 | **Live WebSocket streaming** | Each diagnostic result and discovery event is pushed as soon as it completes. |
| 📈 | **Automated monitoring** | Periodic DNS health checks with change detection and unified diff history. |
| 📦 | **Locally hosted UI** | CSS, JavaScript and fonts are served by the application. No browser-side CDNs. |

> [!NOTE]
> The UI being local does not make the application offline. Diagnostics still contact the target and the configured DNS, WHOIS/RDAP, CT, GeoIP and database sources. See [Diagnostic behavior](#diagnostic-behavior) for running in a more isolated way.

> [!NOTE]
> The UI being local does not make the application offline. Diagnostics still contact the target and the configured DNS, WHOIS/RDAP, CT, GeoIP and database sources. See [Diagnostic behavior](#diagnostic-behavior) for running in a more isolated way.

## 🔒 Security

The application takes untrusted targets and reaches out to them, so the controls below are part of the design, not add-ons.

| Area | Control |
|---|---|
| **Outbound requests (SSRF)** | Targets are normalized, capped at 2048 bytes, resolved once and dialed by pinned address. Private, loopback and link-local ranges are refused unless the matching `ALLOW_*` flag opts in; CGNAT, documentation, multicast and reserved ranges are always refused. HTTP-probe redirects are re-validated. |
| **Commands** | `ping` and `traceroute` receive only a validated numeric address, never user text. |
| **Sessions** | HMAC-signed cookie (`HttpOnly`, `SameSite=Lax`, and `Secure` when `SESSION_COOKIE_SECURE=true` or the request is HTTPS; Compose defaults it to `false` for local HTTP) plus a Redis allowlist record, so logout revokes the session server-side. 12-hour lifetime. |
| **Login** | Constant-time credential comparison, 5 attempts per minute per IP, and a 15-minute refusal after 10 failures. |
| **Requests** | CSRF tokens on every state-changing route, a global per-IP rate limit, stricter limits on login and history, a 3 MiB body limit, and WebSocket origin checks with global and per-IP connection ceilings. |
| **Browser** | Strict CSP (`script-src 'self'`, no inline scripts, no CDNs), `X-Frame-Options`, `X-Content-Type-Options`, HSTS over HTTPS, `Referrer-Policy` and `Permissions-Policy`. All rendered data is HTML-escaped. |
| **Storage** | Redis is the only datastore. There is no SQL database and there are no per-user records, so row-level security does not apply. Admin sessions are stored as SHA-256 digests, never as raw tokens. |
| **Supply chain** | SHA-pinned actions, govulncheck, CodeQL, gitleaks, dependency review, and image scans of both architectures before any tag is published. |

> [!IMPORTANT]
> Port scans, ping and traceroute are open to anonymous visitors by default. Set `SCANS_REQUIRE_LOGIN=true` whenever the dashboard is reachable beyond loopback, and keep `TRUST_PROXY=false` unless clients cannot bypass your reverse proxy.

This tool is intended for authorized network diagnostics and research. Users are responsible for complying with local regulations, and must acknowledge the built-in **Security & Legal Disclosure** before use. To report a vulnerability, see [SECURITY.md](SECURITY.md).

## 🔄 Development workflow

1. Branch from `main`. Direct commits to `main` are not accepted.
2. Make the change and run the local checks below.
3. Open a pull request. [Go CI](.github/workflows/go-ci.yml) runs lint, `go vet`, race-enabled tests, stress and fuzz smoke tests, `govulncheck`, the build, and a Docker build with an image scan on AMD64 and ARM64.
4. Address review findings, then merge once CI is green. Images are published from `main` only after the same gate passes.

```bash
go test -race -count=1 ./...
go run github.com/golangci/golangci-lint/v2/cmd/golangci-lint@v2.14.0 run
govulncheck ./...
npm ci --ignore-scripts && npm test

# Validate and build the container
docker compose config
docker build --check .
docker build -t whois:local .
```

<details>
<summary><b>CI/CD pipeline and supply chain</b></summary>

<br>

GitHub Actions uses commit-SHA-pinned actions for linting, `go vet`, race-enabled tests, deterministic stress tests, fuzz smoke tests, reachable dependency vulnerability scanning, and Docker build checks. Registry-writing jobs reuse that complete gate. Container publication pushes untagged per-architecture digests, scans those exact immutable images, and publishes registry tags only after assembling and verifying their platform digests and attestations. Run-unique digest artifacts coordinate the jobs, so branch and release runs cannot share mutable staging references. The Dockerfile owns the reproducible asset build and embeds a checksum manifest that is verified during the image build and again before publication.

The manual **Delete Old Packages** workflow defaults to a dry run. When explicitly enabled, it prunes only untagged manifests older than 30 days and discovers all children referenced by retained multi-architecture tags before deletion; inspection failures stop deletion for that package.

The Node runtime, container base images, QEMU helper image, Buildx binary, and BuildKit image are pinned exactly in release automation. Runtime `apk add` dependencies intentionally follow compatible patch revisions from the Alpine 3.25 repositories: exact APK pins are not retained indefinitely by Alpine mirrors and would make otherwise reproducible rebuilds fail. CI bypasses the cached runtime stage so those packages are refreshed for every build. Pull requests build and scan both AMD64 and ARM64 images on native runners and block on fixable vulnerabilities at every severity, including advisories without an assigned severity. Publication also scans every immutable architecture digest before it can receive a deployment tag.

</details>

## 📐 Coding standards

- **Go:** `gofmt` formatting and the linters in [.golangci.yml](.golangci.yml) (`govet`, `errcheck`, `staticcheck`, `unused`, `ineffassign`) must pass with zero issues.
- **Errors:** wrap with `%w`, log details with Zap, and return only generic messages to clients.
- **Network code:** never dial a user-supplied host directly. Use `utils.DialTarget` or `utils.ResolveValidatedTarget`, as [internal/service/ssl.go](internal/service/ssl.go) and [internal/service/ping.go](internal/service/ping.go) do.
- **Frontend:** plain ES modules, no inline scripts or external CDNs. Every value written to `innerHTML` goes through `escapeHTML`; [static/js/render.js](static/js/render.js) is the reference.
- **Secrets:** configuration comes from environment variables only. Templates receive `Config.TemplateView()`, which holds no credentials.

## 🧪 Testing

| Suite | Command | Covers |
|---|---|---|
| Unit and integration | `go test -race -count=1 ./...` | Handlers, services and storage against in-memory Redis (miniredis) and local fixtures |
| Stress | `go test -race -tags=stress -count=1 -run '^TestStress' ./internal/service` | 10,000 deterministic DNS lookups over local UDP, TCP and DoH |
| Fuzz | `go test -fuzz` targets in `internal/utils` and `internal/service` | Target normalization and port-spec parsing |
| Frontend | `npm test` | Client state logic, the asset contract and a byte-for-byte reproducible asset build |

<details>
<summary><b>DNS load validation</b></summary>
<br>


The stress suite includes 10,000 normalized IP/domain lookups against local UDP, TCP, and DoH fixtures with 32 workers. It verifies answer types, IPv4/IPv6 PTR, CNAME chains, NXDOMAIN, resolver failover, and truncated UDP replies retried over TCP. This workload is deterministic and runs in CI without public DNS traffic.

```bash
go test -race -tags=stress -count=1 -run '^TestStressDNS' -v ./internal/service

# Optional public-resolver validation: a fixed corpus repeated 10,000 times,
# four workers, at most 40 logical queries/second, with latency/error reporting.
WHOIS_LIVE_DNS_QUERIES=10000 go test -tags=integration -count=1 -timeout=16m -run '^TestLiveDNSQueries$' -v ./internal/service
```

The public test sends A, AAAA, MX, TXT, and IPv4/IPv6 PTR queries through the application's resolver failover to Cloudflare, Google, and Quad9. It is opt-in because results depend on network access and external DNS availability. It reports public-query failures separately from the deterministic stress suite; 10,000 repeated queries are not 10,000 distinct hosts.

</details>

## 🤝 Contributing

Issues and pull requests are welcome. Keep changes focused, add a test for new logic, and follow the patterns in the files linked under [Coding standards](#-coding-standards). Table-driven tests such as [internal/utils/target_test.go](internal/utils/target_test.go) are the model for new test cases. Security reports go through [SECURITY.md](SECURITY.md), not public issues.

## ⚖️ License

Released under the [MIT License](LICENSE).

<div align="center"><a name="readme-top"></a>
<picture>
  <source media="(prefers-color-scheme: dark)" srcset=".github/assets/banner-dark.svg">
  <img alt="WHOIS: one target, every network fact, streamed live" src=".github/assets/banner-light.svg" width="100%">
</picture>

**Self-hosted network diagnostics: paste a domain, URL, IP or CIDR and get WHOIS/RDAP, DNS, TLS, HTTP, CT, GeoIP and port results streamed live.**

[Quick start](#quick-start) · [Docs](docs/) · [Docker](#docker-ghcr) · [MCP](#mcp-server) · [Security](SECURITY.md)

[![CI][ci-badge]][ci] [![GHCR][ghcr-badge]][ghcr] [![Go][go-badge]][gomod] [![License][license-badge]](LICENSE) [![Stars][stars-badge]][stargazers]

</div>

<div align="center">
  <img src=".github/assets/demo.webp" alt="A scan of github.com at 1920×1080: WHOIS, DNSSEC chain, DNS block lists, then the HTTP inspector with firewall, tech stack and social tags" width="100%">
  <br><sub>A scan of <code>github.com</code>, recorded at 1920×1080. regenerate with <a href="scripts/record-demo.mjs"><code>scripts/record-demo.mjs</code></a></sub>
</div>

<details>
<summary><b>Table of contents</b></summary>

- [Features](#features)
- [How it works](#how-it-works)
- [Quick start](#quick-start)
- [Installation](#installation)
- [Configuration](#configuration)
- [MCP server](#mcp-server)
- [Documentation](#documentation)
- [Contributing](#contributing)
- [Security](#security)
- [Star history](#star-history)
- [License](#license)

</details>

## Features

<picture>
  <source media="(prefers-color-scheme: dark)" srcset=".github/assets/features-dark.svg">
  <img alt="Six feature cards: live lookups, DNS and DNSSEC, HTTP inspector, TLS score, monitoring and history, MCP for agents" src=".github/assets/features-light.svg" width="100%">
</picture>

| | Capability | Details |
|---|---|---|
| 🔍 | **Multi-vector lookup** | WHOIS/RDAP, DNS (A, AAAA, MX, NS, TXT, CAA, SPF, DMARC, DS, DNSKEY) with resolver evidence and TTLs, and local GeoIP. |
| 🔏 | **DNSSEC chain & block lists** | Checks that the parent DS matches a published DNSKEY, and asks 10 public filtering resolvers (Quad9, Cloudflare, AdGuard, CleanBrowsing, OpenDNS, DNS4EU, Control D) whether they block the domain. |
| 🔐 | **TLS & HTTP posture** | Certificate chain, SANs, TLS versions, OCSP, redirects, timings, cookies, CORS, security headers, robots.txt and security.txt, graded A–F. |
| 🧱 | **Site fingerprint** | Firewall/CDN detection, inferred tech stack, Open Graph/Twitter tags, favicon, link counts and sitemap.xml. |
| 🌐 | **Subdomain discovery** | Certificate Transparency logs, streamed as they are confirmed. |
| 🛡️ | **Port scan, ping, traceroute** | Open ports with banners; can require login on public deployments. |
| 🧮 | **Subnet calculator** | Exact IPv4/IPv6 math on the server, no network queries. |
| 📈 | **Monitoring** | Scheduled DNS checks with unified-diff change history. |
| 🔑 | **Microsoft Entra ID sign-in** | Optional single sign-on for the admin area, limited to one App Role. |
| 🤖 | **MCP server** | Lets AI assistants run lookups and manage monitoring through `/mcp`. |
| 📦 | **No paid APIs, no CDNs** | Every check runs locally or against free public sources; all UI assets are served by the app. |

## How it works

<picture>
  <source media="(prefers-color-scheme: dark)" srcset=".github/assets/how-it-works-dark.svg">
  <img alt="Four steps: enter a target, it is validated and resolved behind an SSRF guard, checks run in parallel, results stream to your browser" src=".github/assets/how-it-works-light.svg" width="100%">
</picture>

One Go binary serves the UI, the API, `/ws` and `/mcp`. Each target fans out to parallel modules, and each result is pushed to the browser as soon as it is ready. Every outbound connection is resolved once, checked against the private/reserved IP policy and dialed by pinned address, so redirects and DNS rebinding cannot reach your internal network. Details: [docs/diagnostics.md](docs/diagnostics.md).

## Quick start

```bash
git clone https://github.com/arumes31/whois && cd whois
cp .env.example .env   # then set CONFIG_USER, CONFIG_PASS, SECRET_KEY and REDIS_PASSWORD (openssl rand -hex 32)
docker compose -f docker-compose.ghcr.yml up -d
```

Open **http://localhost:14400**.

## Installation

<details open>
<summary><b>Docker (GHCR)</b>: recommended</summary>

<a name="docker-ghcr"></a>

`docker-compose.ghcr.yml` runs the published image with Redis and inherits its hardened runtime settings from [`docker-compose.common.yml`](docker-compose.common.yml): read-only root filesystems, dropped capabilities, health checks and memory limits.

```yaml
services:
  web:
    extends:                      # hardened runtime contract shared with the local build
      file: docker-compose.common.yml
      service: web
    image: ghcr.io/arumes31/whois:latest   # pin sha-<commit> or X.Y.Z in production
  redis:
    extends:
      file: docker-compose.common.yml
      service: redis              # bounded memory, password via REDIS_PASSWORD
volumes:
  redis_data:                     # DNS history, caches and sessions
  whois_data:                     # downloaded GeoIP/OUI databases
```

### Update an existing installation

Back up the existing database and application volumes first. Keep the current `.env`; make sure `REDIS_PASSWORD` is set before running Compose. If Redis already uses a password, retain that value so both services continue to agree. Check the configuration without printing credentials:

```bash
docker compose -f docker-compose.ghcr.yml config --quiet
docker compose -f docker-compose.ghcr.yml pull
docker compose -f docker-compose.ghcr.yml up -d --no-build
```

<details>
<summary><code>docker run</code> alternative (without the Compose hardening)</summary>

```bash
docker network create whois
set -a; . ./.env; set +a   # REDIS_PASSWORD must be set for both containers
docker run -d --name whois-redis --network whois -v whois_redis:/data --restart unless-stopped \
  redis:alpine redis-server --requirepass "$REDIS_PASSWORD"
docker run -d --name whois --network whois -p 127.0.0.1:14400:5000 -v whois_data:/app/data \
  --env-file .env -e REDIS_HOST=whois-redis -e PORT=5000 --restart unless-stopped ghcr.io/arumes31/whois:latest
```

</details>

Compose publishes the app on `127.0.0.1:14400` only. Set `WHOIS_BIND_ADDRESS` when remote access is intentional, and put a TLS reverse proxy in front ([Nginx example](docs/operations.md#reverse-proxy-nginx)).

**Tags**

| Tag | Use |
|---|---|
| `latest` | Latest `main` build that passed the full CI gate |
| `sha-<commit>` | One exact commit (full SHA), recommended for production pinning |
| `X.Y.Z`, `X.Y` | Published when a `vX.Y.Z` release tag is pushed |

**Architectures:** `linux/amd64`, `linux/arm64`. Each published digest has been scanned and carries an SBOM and SLSA provenance.

**Update:** back up the `redis_data` volume, then `docker compose -f docker-compose.ghcr.yml pull && docker compose -f docker-compose.ghcr.yml up -d`.

<details>
<summary>Troubleshooting</summary>

- **Compose refuses to start:** `CONFIG_USER`, `CONFIG_PASS` and `SECRET_KEY` must be set in `.env`; production also rejects placeholder values.
- **WebSocket stays disconnected behind a proxy:** forward the `Upgrade`/`Connection` headers and set `ALLOWED_DOMAIN` ([docs/operations.md](docs/operations.md#reverse-proxy-nginx)).
- **`/readyz` returns 503:** Redis is unreachable; check `docker compose logs -f redis`.
- **`denied` on pull:** the package is public; run `docker logout ghcr.io` to drop stale credentials.
- **Volume permission errors:** the app runs as UID 100; a bind mount instead of the named volume needs `chown -R 100:101 <dir>`.
- **Logs:** `docker compose -f docker-compose.ghcr.yml logs -f web`.

</details>
</details>

<details>
<summary><b>Build from source with Docker</b></summary>

```bash
cp .env.example .env   # set CONFIG_USER, CONFIG_PASS, SECRET_KEY
docker compose up -d --build
```

</details>

<details>
<summary><b>Run without Docker</b></summary>

Requires Go 1.27.5 and a Redis 8 server. The development defaults (`admin`/`admin`, port 5000) are refused when `ENVIRONMENT=production`.

```bash
REDIS_HOST=localhost SECRET_KEY=$(openssl rand -hex 32) go run ./cmd/server
```

</details>

## Configuration

All settings are environment variables. The full list is in [docs/configuration.md](docs/configuration.md).

| Variable | Default | Required | Description |
|---|---|---|---|
| `SECRET_KEY` | - | **yes** | Session signing key, 32+ random bytes |
| `CONFIG_USER` / `CONFIG_PASS` | - | **yes** | Administrator login; changed values and 12+ character password in production |
| `WHOIS_BIND_ADDRESS` | `127.0.0.1` | no | Host address Compose publishes on |
| `WHOIS_PORT` | `14400` | no | Host port Compose publishes on |
| `SESSION_COOKIE_SECURE` | `false` in Compose | no | Set `true` behind HTTPS |
| `SCANS_REQUIRE_LOGIN` | `false` | no | Restrict port scan, ping and traceroute to the administrator |
| `ENABLE_DNS` / `ENABLE_WHOIS` / `ENABLE_SSL` / `ENABLE_HTTP` / `ENABLE_CT` / `ENABLE_GEO` | `true` | no | Turn individual modules off |
| `MCP_READ_TOKEN` / `MCP_WRITE_TOKEN` | - | no | Enable `/mcp` (see below) |
| `ENTRA_ENABLED` + `ENTRA_*` | `false` | no | Microsoft Entra ID sign-in ([setup](docs/configuration.md#microsoft-entra-id-sign-in)) |
| `MAXMIND_ACCOUNT_ID` / `MAXMIND_LICENSE_KEY` | - | no | Free MaxMind account for GeoLite2 GeoIP |

## MCP server

Set `MCP_READ_TOKEN` (lookups only) and/or `MCP_WRITE_TOKEN` (lookups plus adding and removing monitored targets), each at least 32 characters, then point your MCP client at `/mcp`:

```json
{ "mcpServers": { "whois": { "type": "http", "url": "https://whois.example.com/mcp",
  "headers": { "Authorization": "Bearer <MCP_READ_TOKEN>" } } } }
```

Tools: `lookup`, `dns_lookup`, `domain_checks`, `dns_history`, `mac_lookup`, `list_monitored`, and with the write token `monitor_add` and `monitor_remove`.

> [!WARNING]
> Tool results include text written by third parties (WHOIS records, headers, page titles), and that text reaches your assistant's AI provider. A crafted page could attempt prompt injection. Give the write token only to clients you trust.

## Documentation

| Guide | Contents |
|---|---|
| [Configuration](docs/configuration.md) | Every environment variable |
| [Operations](docs/operations.md) | Deployment defaults, GHCR, health checks, volumes, reverse proxy |
| [Diagnostics](docs/diagnostics.md) | Architecture and what each module checks, including its limits |
| [Security controls](docs/security.md) | SSRF protection, sessions, CSP, supply chain |
| [Development](docs/development.md) | Project layout, workflow, coding standards, tests |

## Contributing

Issues and pull requests are welcome. Read [CONTRIBUTING.md](CONTRIBUTING.md), then pick a [good first issue][gfi].

<a href="https://github.com/arumes31/whois/graphs/contributors"><img src="https://contrib.rocks/image?repo=arumes31/whois" alt="Contributors"></a>

## Security

The app connects to targets that users type in, so SSRF protection, CSRF tokens, strict CSP and rate limits are built in ([docs/security.md](docs/security.md)). Port scans, ping and traceroute are open to anonymous visitors by default. Set `SCANS_REQUIRE_LOGIN=true` whenever the dashboard is reachable beyond loopback. Use it only against targets you are authorized to test. Report vulnerabilities privately as described in [SECURITY.md](SECURITY.md).

## Star history

<a href="https://star-history.com/#arumes31/whois&Date">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://api.star-history.com/svg?repos=arumes31/whois&type=Date&theme=dark">
    <img alt="Star history chart" src="https://api.star-history.com/svg?repos=arumes31/whois&type=Date" width="600">
  </picture>
</a>

## License

[MIT](LICENSE)

<p align="right"><a href="#readme-top">Back to top ↑</a></p>

[ci]: https://github.com/arumes31/whois/actions/workflows/go-ci.yml?query=branch%3Amain
[ci-badge]: https://img.shields.io/github/actions/workflow/status/arumes31/whois/go-ci.yml?branch=main&style=flat-square&labelColor=black&logo=githubactions&logoColor=white&label=CI
[ghcr]: https://github.com/arumes31/whois/pkgs/container/whois
[ghcr-badge]: https://img.shields.io/badge/ghcr.io-arumes31%2Fwhois-24e98f?style=flat-square&labelColor=black&logo=docker&logoColor=white
[gomod]: https://github.com/arumes31/whois/blob/main/go.mod
[go-badge]: https://img.shields.io/github/go-mod/go-version/arumes31/whois/main?style=flat-square&labelColor=black&logo=go&logoColor=white
[license-badge]: https://img.shields.io/github/license/arumes31/whois?style=flat-square&labelColor=black&color=24e98f
[stars-badge]: https://img.shields.io/github/stars/arumes31/whois?style=flat-square&labelColor=black&logo=github&color=24e98f
[stargazers]: https://github.com/arumes31/whois/stargazers
[gfi]: https://github.com/arumes31/whois/issues?q=is%3Aopen+is%3Aissue+label%3A%22good+first+issue%22

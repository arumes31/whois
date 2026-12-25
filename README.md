<div align="center"><a name="readme-top"></a>
<picture>
  <source media="(prefers-color-scheme: dark)" srcset=".github/assets/banner-dark.svg">
  <img alt="WHOIS: one target, every network fact, streamed live" src=".github/assets/banner-light.svg" width="100%">
</picture>

**Self-hosted network diagnostics: WHOIS, DNS, TLS, HTTP and port scans, streamed live.**

[Quick start](#quick-start) · [Docs](docs/) · [Docker](#docker-ghcr) · [MCP](#mcp-server) · [Changelog](CHANGELOG.md)

[![CI][ci-badge]][ci] [![GHCR][ghcr-badge]][ghcr] [![Go][go-badge]][gomod] [![License][license-badge]](LICENSE) [![Stars][stars-badge]][stargazers]

</div>

<div align="center">
  <img src=".github/assets/demo.webp" alt="A scan of github.com at 1920×1080: WHOIS, DNSSEC chain, DNS block lists, then the HTTP inspector with firewall, tech stack and social tags" width="100%">
  <br><sub>A live scan of <code>github.com</code>. <a href=".github/assets/README.md#demo-recording">How it was recorded</a></sub>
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
- [Community and support](#community-and-support)
- [Star history](#star-history)
- [License](#license)

</details>

## Features

<picture>
  <source media="(prefers-color-scheme: dark)" srcset=".github/assets/features-dark.svg">
  <img alt="Six feature cards: live lookups, DNS and DNSSEC, HTTP inspector, TLS score, monitoring and history, MCP for agents" src=".github/assets/features-light.svg" width="100%">
</picture>

- **Lookups:** WHOIS/RDAP and DNS (A, AAAA, MX, NS, TXT, CAA, SPF, DMARC, DS, DNSKEY) with resolver evidence and TTLs, plus local GeoIP.
- **DNSSEC and block lists:** checks the parent DS against the published DNSKEY, and asks 10 public filtering resolvers whether they block the domain.
- **TLS and HTTP:** certificate chain, protocol versions, OCSP, redirects, cookies, CORS and security headers, graded A to F.
- **Site fingerprint:** firewall/CDN, tech stack, social tags, favicon, link counts, robots.txt, security.txt and sitemap.
- **Subdomains:** found in Certificate Transparency logs and streamed as they are confirmed.
- **Port scan, ping, traceroute:** open ports with banners; can require login.
- **Subnet calculator:** exact IPv4/IPv6 math, no network queries.
- **Monitoring:** scheduled DNS checks with a diff for every change, unless the record sets are very large.
- **Access:** password login or Microsoft Entra ID for administrators, and an MCP server for AI assistants.
- **No paid APIs, no CDNs:** checks run locally or against free public sources, and the app serves all its own UI files.

## How it works

<picture>
  <source media="(prefers-color-scheme: dark)" srcset=".github/assets/how-it-works-dark.svg">
  <img alt="Four steps: enter a target, it is validated and resolved behind an SSRF guard, checks run in parallel, results stream to your browser" src=".github/assets/how-it-works-light.svg" width="100%">
</picture>

One Go binary validates your target and refuses private or reserved addresses. The checks then run in parallel, and each result reaches the browser as soon as it is ready. Connections to targets go to the address that was checked, so redirects and DNS rebinding cannot reach your internal network ([details](docs/diagnostics.md)).

## Quick start

```bash
git clone https://github.com/arumes31/whois && cd whois
cp .env.example .env   # then fill in 4 values
docker compose -f docker-compose.ghcr.yml up -d
```

In `.env`, set `CONFIG_USER` (not `admin`), `CONFIG_PASS` (12+ characters), `SECRET_KEY` and `REDIS_PASSWORD`. Generate the last two with `openssl rand -hex 32`. Compose refuses to start until all four are set.

Open **http://localhost:14400**.

> [!IMPORTANT]
> Port scans, ping and traceroute are open to every visitor by default. Set `SCANS_REQUIRE_LOGIN=true` and `ALLOWED_DOMAIN` before you expose the dashboard beyond your own machine, and scan only targets you are authorized to test.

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
| `latest`, `edge` | Newest `main` build that passed the full CI gate |
| `sha-<commit>` | One exact commit (full SHA), recommended for production pinning |
| `X.Y.Z`, `X.Y` | Published with each `vX.Y.Z` release (none yet) |

**Architectures:** `linux/amd64`, `linux/arm64`. Each published digest has been scanned and carries an SBOM and SLSA provenance.

**Update:** back up the `redis_data` and `whois_data` volumes and keep your `.env`. Installations from before December 2026 must also set `REDIS_PASSWORD`.

```bash
docker compose -f docker-compose.ghcr.yml pull && docker compose -f docker-compose.ghcr.yml up -d
```

<details>
<summary>Troubleshooting</summary>

- **Compose refuses to start:** `CONFIG_USER`, `CONFIG_PASS`, `SECRET_KEY` and `REDIS_PASSWORD` must be set in `.env`; production also rejects placeholder values.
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
cp .env.example .env   # set CONFIG_USER, CONFIG_PASS, SECRET_KEY and REDIS_PASSWORD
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
| `REDIS_PASSWORD` | - | **yes** in Compose | Password shared by the app and the bundled Redis |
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

## Community and support

- **Questions and bugs:** [open an issue](https://github.com/arumes31/whois/issues/new/choose).
- **Vulnerabilities:** report them privately as described in [SECURITY.md](SECURITY.md). The built-in protections are listed in [docs/security.md](docs/security.md).
- **Conduct:** everyone taking part follows the [Code of Conduct](CODE_OF_CONDUCT.md).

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

[ci]: https://github.com/arumes31/whois/actions/workflows/docker-publish.yml?query=branch%3Amain
[ci-badge]: https://img.shields.io/github/actions/workflow/status/arumes31/whois/docker-publish.yml?branch=main&style=flat-square&labelColor=black&logo=githubactions&logoColor=white&label=CI
[ghcr]: https://github.com/arumes31/whois/pkgs/container/whois
[ghcr-badge]: https://img.shields.io/badge/ghcr.io-arumes31%2Fwhois-24e98f?style=flat-square&labelColor=black&logo=docker&logoColor=white
[gomod]: https://github.com/arumes31/whois/blob/main/go.mod
[go-badge]: https://img.shields.io/github/go-mod/go-version/arumes31/whois/main?style=flat-square&labelColor=black&logo=go&logoColor=white
[license-badge]: https://img.shields.io/github/license/arumes31/whois?style=flat-square&labelColor=black&color=24e98f
[stars-badge]: https://img.shields.io/github/stars/arumes31/whois?style=flat-square&labelColor=black&logo=github&color=24e98f
[stargazers]: https://github.com/arumes31/whois/stargazers
[gfi]: https://github.com/arumes31/whois/issues?q=is%3Aopen+is%3Aissue+label%3A%22good+first+issue%22

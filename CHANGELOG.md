# Changelog

Notable changes to whois. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

No version has been released yet: `latest` follows `main`, and `sha-<commit>` image tags identify exact builds. The entries below start in August 2026; older history is in the [commit log](https://github.com/arumes31/whois/commits/main).

## [Unreleased]

### Added

- The DNS tool accepts service names such as `_dmarc.example.com` and `_sip._tcp.example.com` (2026-12-25).
- `edge` image tag and a signed provenance attestation for published images (2026-12-25).
- Compose passes `ENTRA_AUTHORITY` to the app for national clouds (2026-12-25).
- MCP server at `/mcp` with separate read and write bearer tokens (2026-12-14).
- Microsoft Entra ID sign-in for the administrator area, limited to one App Role (2026-12-14).
- Firewall/CDN and tech-stack detection, social tags, link counts, sitemap, DNSSEC chain check and block-list status (2026-12-14).
- `SCANS_REQUIRE_LOGIN` restricts port scans, ping and traceroute to the administrator (2026-10-22).
- IPv4/IPv6 subnet calculator (2026-10-09).
- DNS results carry status, resolver, record owners and TTLs for every requested type (2026-10-09).

### Changed

- **Breaking:** with `ALLOWED_DOMAIN` set, requests for any other domain get HTTP 403, so a reverse proxy has to pass the original `Host` header. IP addresses and names without a dot keep working (2026-12-25).
- One client can use at most half of the lookup, service and scan slots, so bulk lookups of a single user run slower. The fixed limit of 4 lookups per WebSocket is gone (2026-12-25).
- `ENABLE_DNS=false` also turns off the DNS tool, subdomain discovery and the DNS trace (2026-12-25).
- Administrators need to sign in again after this update, because sessions are stored in a new place and signed with a new key (2026-12-25).
- Rate limits, the login lockout and the WebSocket limit count an IPv6 /64 network as one client (2026-12-25).
- The request log records paths without query strings (2026-12-25).
- **Breaking:** Compose refuses to start without `REDIS_PASSWORD` (2026-12-15).
- Redis evicts only keys with a TTL (`volatile-lru`), so the monitored-target list is never evicted (2026-12-15).
- The container image defaults to `ENVIRONMENT=production` and rejects default credentials outside Compose too (2026-12-11).
- `/metrics` answers only loopback clients unless `TRUSTED_IPS` is widened (2026-10-22).
- New terminal-style interface without Bootstrap, HTMX or other third-party UI libraries (2026-08-06).

### Removed

- BGP and ASN lookup (2026-10-10).

### Fixed

- Startup panic in production when `CORS_ORIGINS` is empty (2026-12-11).
- Only one replica runs the DNS monitor at a time, and it honours `DNS_MAX_ATTEMPTS` (2026-12-15).
- DNS failures under heavy lookup load (2026-10-09).

### Security

- Ping and traceroute output, and answers of an internal resolver, show private addresses as `internal address` (2026-12-25).
- Changing the administrator user name or password ends every session (2026-12-25).
- Redis no longer evicts login lockouts and the history of monitored targets, and the nightly check also protects snapshots from before this update. DNS results above 64 KiB are not saved to the history (2026-12-25).
- The CSRF cookie is `Secure` for proxied HTTPS, responses have a 15-minute write limit, and the application files in the image belong to root (2026-12-25).
- Cached lookups can no longer evict administrator sessions from Redis, results above 256 KiB are not cached, and a result is cached under the normalized target (2026-12-25).
- Lookups of visitors no longer push the monitoring job's entries out of a target's DNS history (2026-12-25).
- Error texts and DNS results no longer contain the addresses of internal resolvers, proxies and containers (2026-12-25).
- Addresses that server policy blocks are no longer listed for a name that resolves to them (2026-12-25).
- A bulk upload with more than 10,000 separators is refused before it is parsed (2026-12-25).
- A malformed WHOIS reply can no longer stop the server (2026-12-25).
- A history diff is no longer computed when its two snapshots together exceed 1000 lines, which limits the line-dependent memory cost of each diff (2026-12-25).
- Response headers from remote servers are read up to a fixed size, and WHOIS replies of 1 MiB or more are refused (2026-12-25).
- Refused addresses get no reverse DNS lookup, and single-record DNS lookups follow the same address policy as every other check (2026-12-25).
- 6to4 addresses are checked by their embedded IPv4 address; the Azure platform endpoint and IPv6 site-local addresses are refused (2026-12-25).
- Go 1.27.5 and `golang.org/x/net` 0.64.0 fix reachable `govulncheck` findings (2026-12-11).
- Targets are capped at 2048 bytes and MAC addresses are parsed before any Redis access (2026-12-11).
- The amount of work one HTTP port scan can trigger is bounded (2026-11-11).
- Login attempts are throttled per IP, with a 15-minute refusal after 10 failures (2026-10-22).
- NAT64 addresses are checked by their embedded IPv4 address, so they cannot reach private targets (2026-10-22).
- Logout revokes administrator sessions on the server through a Redis allowlist (2026-09-05).

[Unreleased]: https://github.com/arumes31/whois/commits/main

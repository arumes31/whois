# Security controls

The application takes untrusted targets and reaches out to them, so the controls below are part of the design, not add-ons.

| Area | Control |
|---|---|
| **Outbound requests (SSRF)** | Targets are normalized, capped at 2048 bytes, resolved once and dialed by pinned address. Private, loopback and link-local ranges are refused unless the matching `ALLOW_*` flag opts in; CGNAT, documentation, multicast and reserved ranges are always refused. NAT64 addresses in the well-known prefix `64:ff9b::/96` and 6to4 addresses (`2002::/16`) are judged by the IPv4 address they embed. Refused addresses that a name resolves to are not shown and get no reverse DNS lookup. HTTP-probe redirects are re-validated. |
| **Remote responses** | Bodies and headers from remote servers are read up to a fixed size, a WHOIS reply of 1 MiB or more is an error, and a history diff is not computed when its two snapshots together exceed 1000 lines. |
| **Error texts** | Errors shown to visitors leave out resolver, proxy and local addresses; the full text is in the server log. Resolvers with an internal address, a name without a dot or an ending such as `.internal`, `.lan` or `.local` appear as `internal resolver`; other resolver names are shown. |
| **Internal addresses** | Private, loopback, link-local and CGNAT addresses in ping and traceroute output, and in the answers of an internal resolver, appear as `internal address` unless the matching `ALLOW_*` flag is set. The DNS history stores them the same way, so it does not show a change from one internal address to another. |
| **Commands** | `ping` and `traceroute` receive only a validated numeric address, never user text. |
| **Sessions** | HMAC-signed cookie (`HttpOnly`, `SameSite=Lax`, and `Secure` when `SESSION_COOKIE_SECURE=true` or the request is HTTPS; Compose defaults it to `false` for local HTTP) plus a Redis allowlist record, so logout revokes the session server-side. 12-hour lifetime. Changing `CONFIG_USER`, `CONFIG_PASS` or `SECRET_KEY` ends every session. |
| **Login** | Constant-time credential comparison, 5 attempts per minute per client, and a 15-minute refusal after 10 failures. |
| **Requests** | CSRF tokens on every state-changing route, a global per-client rate limit, stricter limits on login and history, a 3 MiB body limit, WebSocket origin checks with global and per-client connection ceilings, and at most half of the lookup, service and scan slots for one client. With `ALLOWED_DOMAIN` set, requests for other domains are refused, which stops DNS rebinding. A client is one IPv4 address or one IPv6 /64 network. The request log records paths without query strings. |
| **Browser** | Strict CSP (`script-src 'self'`, no inline scripts, no CDNs), `X-Frame-Options`, `X-Content-Type-Options`, HSTS over HTTPS, `Referrer-Policy` and `Permissions-Policy`. All rendered data is HTML-escaped. |
| **Storage** | Redis is the only datastore. There is no SQL database and there are no per-user records, so row-level security does not apply. Admin sessions are stored as SHA-256 digests, never as raw tokens, in a key that Redis does not evict. The same applies to login lockouts and to the history of monitored targets, where entries of the monitoring job are kept before those of visitors. |
| **Supply chain** | SHA-pinned actions, govulncheck, CodeQL, gitleaks, dependency review, and image scans of both architectures before any tag is published. |

> [!IMPORTANT]
> Port scans, ping and traceroute are open to anonymous visitors by default. Set `SCANS_REQUIRE_LOGIN=true` whenever the dashboard is reachable beyond loopback, and keep `TRUST_PROXY=false` unless clients cannot bypass your reverse proxy.

This tool is intended for authorized network diagnostics and research. Users are responsible for complying with local regulations, and must acknowledge the built-in **Security & Legal Disclosure** before use. To report a vulnerability, see [SECURITY.md](../SECURITY.md).

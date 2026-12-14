# How diagnostics work

## Architecture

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

## Diagnostic behavior in detail

Target classification, TLS/HTTP inspection, DNS failover and port scanning are performed directly by the application and do not require a paid intelligence provider. GeoIP, CT, WHOIS/RDAP and configured public DNS resolvers remain optional external data sources.

**Subnets.** Use **Quick tools → Subnet calculator** or enter a CIDR directly in the target queue, for example `192.168.1.129/24` or `2001:db8::1/64`. The server calculates the network, final address and exact decimal address count locally, even when no modules are selected. IPv4 also reports masks and usable hosts, with both endpoints usable for `/31` and a single host for `/32`; these prefixes have no broadcast field. IPv6 counts remain exact through `/0` and do not use IPv4 broadcast or usable-host conventions. Results and exports preserve the input address and normalized network. No provider or DNS query is needed for a subnet calculation.

**Registration.** Lookups query RDAP first and fall back to WHOIS when RDAP is unavailable or unsupported. Domain results retain registrar, dates, statuses, nameservers and registry DNSSEC declarations. IP results show allocation ranges, network names, organizations and available abuse contacts separately from domain fields. Results include their protocol source, retrieval time and a registry response link when available; raw registration evidence remains expandable. A registry DNSSEC declaration is not a live DNSSEC validation, and an allocation's country is not the IP's physical location. Registration queries for subdomains use the ICANN registration boundary, including private hosting suffixes and internationalized names, while preserving the original diagnostic target.

**Scan states.** Scan results distinguish server-policy blocks, profile-only targets and modules that do not apply to an IP address. Those states do not claim a clean diagnostic run.

**DNS evidence.** DNS results preserve the `.` target in Null MX and unavailable SRV records; a single `0 .` MX means the domain does not accept email, while a Null MX mixed with other MX records is flagged as an invalid mail policy. DNS responses retain the existing record arrays and add `dns_details` for each requested type: answer, NXDOMAIN, NODATA or error, plus resolver, transport, observation time, record owners and TTLs. Partial failures remain visible and prevent aggregate caching; successful profiles are cached only within their shortest remaining positive or negative TTL. DNS change history records only complete successful lookup snapshots, so partial failures are not stored as record removals; the live results and exports retain failure evidence. TTLs describe the observation time, and DNSSEC record presence does not imply validation.

**GeoIP, TLS and HTTP.** GeoIP results identify the actual resolved IP and distinguish missing coordinates from valid zero coordinates. TLS results include DNS and IP certificate identities and separate reported OCSP status, signer authorization and response freshness. HTTP checks evaluate effective script policies and enforced CSP framing protection.

**Lookup databases and isolation.** Automatic GeoIP/OUI downloads and periodic updates are enabled by default. Set `AUTO_UPDATE_DATABASES=false` for offline startup and pre-populate the persistent lookup-data volume. An existing explicit `false` remains effective after upgrading. MaxMind downloads require both account variables and use HTTP Basic Authentication exclusively against MaxMind's HTTPS download endpoint; credentials are never placed in a URL or forwarded across redirects. There is no unauthenticated third-party GeoIP mirror fallback. For a more isolated deployment, also disable unneeded external-source feature flags and point DNS settings at internal resolvers. Target resolution and reverse DNS use the system resolver of the host or container, not `DNS_SERVERS`, so configure that resolver as well.


# Development

## Project structure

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

## Development workflow

1. Branch from `main`. Direct commits to `main` are not accepted.
2. Make the change and run the local checks below.
3. Open a pull request. [Go CI](../.github/workflows/go-ci.yml) runs lint, `go vet`, race-enabled tests, stress and fuzz smoke tests, `govulncheck`, the build, and a Docker build with an image scan on AMD64 and ARM64.
4. Address review findings, then merge once CI is green. Images are published from `main` only after the same gate passes.

```bash
go test -race -count=1 ./...
go run github.com/golangci/golangci-lint/v2/cmd/golangci-lint@v2.16.0 run
govulncheck ./...
npm ci --ignore-scripts && npm test

# Validate and build the container (needs a .env with CONFIG_USER, CONFIG_PASS, SECRET_KEY and REDIS_PASSWORD; see the README quick start)
docker compose config
docker build --check .
docker build -t whois:local .
```

### CI/CD pipeline and supply chain

GitHub Actions uses commit-SHA-pinned actions for linting, `go vet`, race-enabled tests, deterministic stress tests, fuzz smoke tests, reachable dependency vulnerability scanning, and Docker build checks. Registry-writing jobs reuse that complete gate. Container publication pushes untagged per-architecture digests, scans those exact immutable images, and publishes registry tags only after assembling and verifying their platform digests and attestations. Run-unique digest artifacts coordinate the jobs, so branch and release runs cannot share mutable staging references. The Dockerfile owns the reproducible asset build and embeds a checksum manifest that is verified during the image build and again before publication.

The manual **Delete Old Packages** workflow defaults to a dry run. When explicitly enabled, it prunes only untagged manifests older than 30 days and discovers all children referenced by retained multi-architecture tags before deletion; inspection failures stop deletion for that package.

The Node runtime, container base images, QEMU helper image, Buildx binary, and BuildKit image are pinned exactly in release automation. Runtime `apk add` dependencies intentionally follow compatible patch revisions from the Alpine 3.25 repositories: exact APK pins are not retained indefinitely by Alpine mirrors and would make otherwise reproducible rebuilds fail. CI bypasses the cached runtime stage so those packages are refreshed for every build. Pull requests build and scan both AMD64 and ARM64 images on native runners and block on fixable vulnerabilities at every severity, including advisories without an assigned severity. Publication also scans every immutable architecture digest before it can receive a deployment tag.


## Coding standards

- **Go:** `gofmt` formatting and the linters in [.golangci.yml](../.golangci.yml) (`govet`, `errcheck`, `staticcheck`, `unused`, `ineffassign`) must pass with zero issues.
- **Errors:** wrap with `%w`, log details with Zap, and return only generic messages to clients.
- **Network code:** never dial a user-supplied host directly. Use `utils.DialTarget` or `utils.ResolveValidatedTarget`, as [internal/service/ssl.go](../internal/service/ssl.go) and [internal/service/ping.go](../internal/service/ping.go) do.
- **Frontend:** plain ES modules, no inline scripts or external CDNs. Every value written to `innerHTML` goes through `escapeHTML`; [static/js/render.js](../static/js/render.js) is the reference.
- **Secrets:** configuration comes from environment variables only. Templates receive `Config.TemplateView()`, which holds no credentials.

## Testing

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


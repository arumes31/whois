# Operations

## Deployment defaults

Compose binds port 14400 to `127.0.0.1` by default and runs both services with read-only root filesystems, bounded process counts, and writable named volumes only for application data. Set `WHOIS_BIND_ADDRESS` only when remote access is intentional.

> [!IMPORTANT]
> Local Compose uses plain HTTP, so `.env.example` sets `SESSION_COOKIE_SECURE=false`. When the browser reaches the application through an HTTPS reverse proxy, set `SESSION_COOKIE_SECURE=true` so the browser never sends the administrator session cookie over plain HTTP. Plain HTTP administration should remain limited to a trusted loopback workstation.

Configuration login attempts are limited to a burst of 5 per client IP, or per /64 network for IPv6 (refilling at 5 per minute), and a client is refused for 15 minutes after 10 failed logins. Failed attempts are logged with the client IP. Administrator sessions use signed cookies plus a Redis allowlist record with an expiry time. Logout deletes the server-side record, so a copied cookie cannot be replayed afterward. Configuration login and protected configuration routes fail closed with HTTP 503 when Redis is unavailable. An upgrade that changes how sessions are stored requires administrators to sign in again; the changelog says so.

## Run the published GHCR image

The local and GHCR definitions both inherit their hardened runtime contract from `docker-compose.common.yml`. The GHCR leaf never inherits the local `build` rule, so the rendered published-image configuration is image-only while retaining identical Redis, security, feature, and concurrency settings.

```bash
cp .env.example .env
# Set CONFIG_USER, CONFIG_PASS, SECRET_KEY and REDIS_PASSWORD in .env.
docker compose -f docker-compose.ghcr.yml config
docker compose -f docker-compose.ghcr.yml pull
docker compose -f docker-compose.ghcr.yml up -d --no-build
```

Published `latest`, `edge`, release, and commit-SHA tags are assembled only after the full reusable Go CI gate and both architecture builds pass. Each architecture is pushed without a staging tag, verified and scanned by immutable digest, then the final manifest is checked for the exact `linux/amd64` and `linux/arm64` digests. The verifier also requires an SPDX SBOM and SLSA provenance attestation that explicitly references each platform digest. The final manifest also carries a signed GitHub provenance attestation: `gh attestation verify oci://ghcr.io/arumes31/whois:latest --repo arumes31/whois`.

## Health checks, logs and data

`GET /livez` reports process liveness and is used by Docker. `GET /readyz` is dependency-aware: it returns HTTP 200 when Redis is connected and HTTP 503 when Redis is unavailable. `GET /health` remains a backward-compatible readiness alias.

```bash
curl --fail http://localhost:14400/livez
curl --fail http://localhost:14400/readyz
docker compose ps
docker compose logs -f web redis
```

> [!WARNING]
> The `whois_data` and `redis_data` named volumes contain downloaded lookup data and application history. Back them up before upgrades that remove or recreate volumes. `docker compose down` preserves them; `docker compose down --volumes` deletes them.

Redis is bounded to 192 MiB with `volatile-lru` eviction by default (only keys with a TTL, such as caches, counters and the DNS history of targets that are not monitored, are evicted; the monitored-target list with its history, administrator sessions and login lockouts are kept), below the 256 MiB container limit. Override `REDIS_MAXMEMORY` or `REDIS_MAXMEMORY_POLICY` only after accounting for Redis overhead and the container memory limit.

### Back up and restore Redis

The monitored targets, the DNS history and the sessions are in `redis_data`. The lookup databases in `whois_data` are downloaded again when they are missing. Run these commands in the directory of `docker-compose.yml`.

```bash
# Back up: write a snapshot, then copy the data into a new directory
docker compose exec redis sh -c 'REDISCLI_AUTH="$REDIS_PASSWORD" redis-cli SAVE'
docker compose cp redis:/data ./redis-backup

# Restore: replaces the current data. Redis must be stopped, or it overwrites the files when it exits
docker compose stop web redis
docker compose run --rm --no-deps -v "$PWD/redis-backup:/backup:ro" --entrypoint sh redis \
  -c 'rm -rf /data/* && cp -R /backup/. /data/'
docker compose up -d
```

The backup contains the lookup history, so store it like the server itself. Sessions in a restored backup stay valid until they expire; change `CONFIG_PASS` or `SECRET_KEY` to end them.

## Reverse proxy (Nginx)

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

Leave `TRUST_PROXY=false` when port 14400 is reachable directly. Enable it only when clients cannot bypass the reverse proxy, and set `TRUSTED_PROXIES` to that proxy's exact IP/CIDR ranges. Forwarded client-IP headers affect access controls such as `/metrics`. Set `ALLOWED_DOMAIN` to the public hostname and keep `WS_SKIP_ORIGIN_CHECK=false`. The proxy must pass the original `Host` header, as above, because requests for other domains are refused.

Lookup, scan and connection limits count per client. Behind a proxy without `TRUST_PROXY=true`, all visitors count as one client and share one allowance.


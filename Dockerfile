FROM node:26.14.0-alpine3.24@sha256:0b8e30cad39525bc7475b098af04fae90f37a981945a51bc129288087ec9129f AS assets
WORKDIR /assets
COPY package.json package-lock.json ./
RUN npm ci --ignore-scripts --no-audit --no-fund
COPY scripts ./scripts
COPY static ./static
COPY templates ./templates
RUN npm run build:assets && npm run assets:check

FROM golang:1.27.5-alpine3.24@sha256:b06f2e2c1335c73a9a528db388690cf5190e2d93d1352bfe962ddd2cfc21b968 AS builder
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/whois-app ./cmd/server

FROM alpine:3.25.0@sha256:69447917796609cfd4bc55d0e4989e311549510ca3c5ee4eb768e25dce5f78bc AS runtime
LABEL org.opencontainers.image.authors="https://github.com/arumes31" \
      org.opencontainers.image.source="https://github.com/arumes31/whois"
WORKDIR /app
# Fail closed outside Compose: production mode rejects default credentials,
# short signing keys and wildcard CORS.
ENV ENVIRONMENT=production

# Alpine repositories retain the supported branch, not every historical APK
# patch. Package names deliberately follow v3.25 security patches; see README.
RUN addgroup -S -g 101 whoisgroup \
    && adduser -S -D -H -u 100 -G whoisgroup whoisuser \
    && apk upgrade --no-cache \
    && apk add --no-cache --upgrade 'busybox>=1.38.0-r13' 'busybox-binsh>=1.38.0-r13' 'ssl_client>=1.38.0-r13' \
    && apk add --no-cache tzdata ca-certificates traceroute iputils

COPY --from=builder --chown=100:101 /out/whois-app ./whois-app
COPY --from=assets --chown=100:101 /assets/templates ./templates
COPY --from=assets --chown=100:101 /assets/static ./static
COPY --from=assets --chown=100:101 /assets/assets.sha256 ./assets.sha256
COPY --chown=100:101 data ./data
COPY --chown=100:101 --chmod=0555 entrypoint.sh ./entrypoint.sh

# Fail the build if the final runtime copy differs from the deterministic asset stage.
RUN sha256sum -c ./assets.sha256

USER 100:101

HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
  CMD wget --no-verbose --tries=1 --spider http://localhost:5000/livez || exit 1

EXPOSE 5000
ENTRYPOINT ["./entrypoint.sh"]

FROM node:26.15.1-alpine3.24@sha256:dd6f241b9c59c6b93629e3b597f4581a834bce342b9834a68cd6cb264abe113f AS assets
WORKDIR /assets
COPY package.json package-lock.json ./
RUN npm ci --ignore-scripts --no-audit --no-fund
COPY scripts ./scripts
COPY static ./static
COPY templates ./templates
# The runtime user does not own these files, so a strict umask on the build host
# must not make them unreadable.
RUN npm run build:assets && npm run assets:check && chmod -R a+rX static templates assets.sha256

FROM golang:1.27.5-alpine3.24@sha256:73ccbb50bd7aee45389a12248d61e76f144a841429551fd6208201b535b09868 AS builder
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/whois-app ./cmd/server

FROM alpine:3.25.1@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e AS runtime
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

# Only data/ belongs to the runtime user, so the app cannot change its own files.
COPY --from=builder /out/whois-app ./whois-app
COPY --from=assets /assets/templates ./templates
COPY --from=assets /assets/static ./static
COPY --from=assets /assets/assets.sha256 ./assets.sha256
COPY --chown=100:101 data ./data
COPY --chmod=0555 entrypoint.sh ./entrypoint.sh

# Fail the build if the final runtime copy differs from the deterministic asset stage.
RUN sha256sum -c ./assets.sha256

USER 100:101

HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
  CMD wget --no-verbose --tries=1 --spider http://localhost:5000/livez || exit 1

EXPOSE 5000
ENTRYPOINT ["./entrypoint.sh"]

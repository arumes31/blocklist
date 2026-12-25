# Stage 1: Minify embedded JavaScript without modifying tracked source files.
FROM node:26.15.1-alpine3.25@sha256:5f34ae846dc28d3666d2929d94301a3cf79ca946c36f467525ee869dfb171e33 AS assets

WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci --ignore-scripts --no-audit --no-fund
COPY scripts/build-assets.cjs ./scripts/build-assets.cjs
COPY cmd/server/static/js ./cmd/server/static/js
RUN npm run build:assets

# Stage 2: Build
FROM golang:1.27.5-alpine3.25@sha256:8a75a689dd0c842764e6df05ff6d8a06fd2c2824f3668352f747bef28e6b39fa AS builder

WORKDIR /app

# Install only the build dependency required for module retrieval.
RUN apk add --no-cache git

# Copy dependency files
COPY go.mod go.sum ./
RUN go mod download

# Copy source code
COPY . .

# Overlay generated assets before go:embed runs. URLs and load order stay intact.
COPY --from=assets /app/.build/js/ ./cmd/server/static/js/

# Build the application, stripped like the release binaries. Panic traces stay readable.
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o blocklist-server ./cmd/server

# Stage 3: Final Image (no Node.js or npm dependencies)
FROM alpine:3.25.1@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e AS runtime
LABEL maintainer="arumes31 <https://github.com/arumes31>"
LABEL org.opencontainers.image.source="https://github.com/arumes31"
LABEL org.opencontainers.image.description="Hardened Blocklist API with GeoIP and RBAC"

# Create a non-root user
RUN addgroup -S blocklist && adduser -S blocklist -G blocklist

# Install runtime data and apply targeted OpenSSL and BusyBox security updates without a
# non-reproducible full-system upgrade.
RUN apk add --no-cache --upgrade ca-certificates tzdata libcrypto3 libssl3 'busybox>=1.38.0-r13' 'busybox-binsh>=1.38.0-r13' 'ssl_client>=1.38.0-r13'

WORKDIR /home/blocklist/

# Copy the binary from builder. Root owns it, so the service user cannot replace it.
COPY --from=builder /app/blocklist-server .

# Create GeoIP directories; the service user can write only to the download directory.
RUN mkdir -p /usr/share/GeoIP /home/blocklist/geoip && \
    chown root:root /home/blocklist && \
    chown blocklist:blocklist /home/blocklist/geoip

USER blocklist

EXPOSE 5000

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD wget --no-verbose --tries=1 --spider http://localhost:5000/health || exit 1

ENTRYPOINT ["./blocklist-server"]

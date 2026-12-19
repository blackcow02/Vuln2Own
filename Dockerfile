# syntax=docker/dockerfile:1
# Vuln2Own app image: Go build + pinned Trivy binary. The Trivy DB is warmed
# into the persistent /data volume on first boot, not baked into the image
# (ADR 0008). Docker Scout is optional; uploads cover Scout without the CLI.

FROM golang:1.27 AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/vuln2own ./cmd/vuln2own

FROM aquasec/trivy:0.77.0 AS trivy

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/*

COPY --from=trivy /usr/local/bin/trivy /usr/local/bin/trivy
COPY --from=build /out/vuln2own /usr/local/bin/vuln2own
COPY data/synthetic /app/data/synthetic
COPY data/feeds /app/data/feeds

WORKDIR /app
ENV ADDR=:8080 \
    DB_PATH=/data/vuln2own.db \
    TRIVY_CACHE_DIR=/data/trivy-cache \
    SYNTH_DIR=/app/data/synthetic \
    FEEDS_DIR=/app/data/feeds
VOLUME ["/data"]
EXPOSE 8080

# Warm the Trivy DB in the background on first boot, then run the app.
CMD ["/bin/sh", "-c", "trivy image --format json --download-db-only >/dev/null 2>&1 & exec /usr/local/bin/vuln2own serve"]

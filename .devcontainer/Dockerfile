FROM ghcr.io/blackcow02/claude-fireworks-base:latest

USER root

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates git curl tar \
    && rm -rf /var/lib/apt/lists/*

RUN mkdir -p /home/claudeuser/.npm-global/lib \
    && chown -R claudeuser:claudeuser /home/claudeuser/.npm-global

# Zscaler root CA (build context is the repo root, so this reads ./zscaler-root-ca.pem)
COPY zscaler-root-ca.pem /usr/local/share/ca-certificates/zscaler-root-ca.crt
RUN update-ca-certificates

# Node reads its own variable; Go, Trivy and Scout use the system store, and
# SSL_CERT_FILE covers tools that only look there.
ENV NODE_EXTRA_CA_CERTS=/etc/ssl/certs/ca-certificates.crt
ENV SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt

# ---------------------------------------------------------------------------
# Scanners for Vuln2Own (pinned; bump deliberately)
# ---------------------------------------------------------------------------
ARG TRIVY_VERSION=0.77.0
ARG SCOUT_VERSION=1.30.0

# Trivy: verified against the release's published checksums file
RUN set -eux; \
    case "$(dpkg --print-architecture)" in \
      amd64) TRIVY_ARCH=64bit ;; \
      arm64) TRIVY_ARCH=ARM64 ;; \
      *) echo "unsupported architecture"; exit 1 ;; \
    esac; \
    cd /tmp; \
    curl -fsSLO "https://github.com/aquasecurity/trivy/releases/download/v${TRIVY_VERSION}/trivy_${TRIVY_VERSION}_Linux-${TRIVY_ARCH}.tar.gz"; \
    curl -fsSLO "https://github.com/aquasecurity/trivy/releases/download/v${TRIVY_VERSION}/trivy_${TRIVY_VERSION}_checksums.txt"; \
    grep " trivy_${TRIVY_VERSION}_Linux-${TRIVY_ARCH}.tar.gz\$" "trivy_${TRIVY_VERSION}_checksums.txt" | sha256sum -c -; \
    tar -xzf "trivy_${TRIVY_VERSION}_Linux-${TRIVY_ARCH}.tar.gz" -C /usr/local/bin trivy; \
    rm -f /tmp/trivy_*; \
    trivy --version

# Docker Scout: installed as a Docker CLI plugin, with a shortcut on PATH
RUN set -eux; \
    ARCH="$(dpkg --print-architecture)"; \
    cd /tmp; \
    curl -fsSLO "https://github.com/docker/scout-cli/releases/download/v${SCOUT_VERSION}/docker-scout_${SCOUT_VERSION}_linux_${ARCH}.tar.gz"; \
    mkdir -p /usr/local/lib/docker/cli-plugins; \
    tar -xzf "docker-scout_${SCOUT_VERSION}_linux_${ARCH}.tar.gz" -C /usr/local/lib/docker/cli-plugins docker-scout; \
    chmod 0755 /usr/local/lib/docker/cli-plugins/docker-scout; \
    ln -sf /usr/local/lib/docker/cli-plugins/docker-scout /usr/local/bin/docker-scout; \
    rm -f /tmp/docker-scout_*

USER claudeuser

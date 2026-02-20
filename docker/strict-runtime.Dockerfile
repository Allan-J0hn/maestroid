FROM ubuntu:24.04

ARG DEBIAN_FRONTEND=noninteractive
ARG JADX_VERSION=1.5.0
ARG JADX_SHA256

RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    curl \
    unzip \
    python3 \
    python3-pip \
    python3-venv \
    openjdk-17-jre-headless \
    aapt \
    apksigner \
 && rm -rf /var/lib/apt/lists/*

RUN if [ -z "$JADX_SHA256" ]; then \
            echo "JADX_SHA256 build arg is required" >&2; exit 1; \
        fi

RUN set -eux; \
        NORMALIZED_SHA256="$(printf '%s' "$JADX_SHA256" | tr -d '\r' | grep -Eo '[A-Fa-f0-9]{64}' | head -n1 | tr 'A-F' 'a-f')"; \
        if [ -z "$NORMALIZED_SHA256" ]; then \
            echo "Unable to parse 64-hex JADX SHA256 from build arg" >&2; exit 1; \
        fi; \
        mkdir -p /opt/jadx; \
        curl -fsSL -o /tmp/jadx.zip "https://github.com/skylot/jadx/releases/download/v${JADX_VERSION}/jadx-${JADX_VERSION}.zip"; \
        echo "${NORMALIZED_SHA256}  /tmp/jadx.zip" | sha256sum -c -; \
        unzip -q /tmp/jadx.zip -d /opt/jadx; \
        rm -f /tmp/jadx.zip; \
        ln -s /opt/jadx/bin/jadx /usr/local/bin/jadx

WORKDIR /workspace

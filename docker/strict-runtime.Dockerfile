FROM ubuntu:24.04

ARG DEBIAN_FRONTEND=noninteractive
# Defaults come from tools/toolchain.lock.json; pass both to override.
ARG JADX_VERSION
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

COPY tools/toolchain.lock.json /tmp/toolchain.lock.json

RUN set -eux; \
        LOCK_VERSION="$(python3 -c 'import json; print(json.load(open("/tmp/toolchain.lock.json"))["tools"]["jadx"]["version"])')"; \
        LOCK_SHA256="$(python3 -c 'import json; print(json.load(open("/tmp/toolchain.lock.json"))["tools"]["jadx"]["sha256"])')"; \
        VERSION="${JADX_VERSION:-$LOCK_VERSION}"; \
        RAW_SHA256="${JADX_SHA256:-$LOCK_SHA256}"; \
        NORMALIZED_SHA256="$(printf '%s' "$RAW_SHA256" | tr -d '\r' | grep -Eo '[A-Fa-f0-9]{64}' | head -n1 | tr 'A-F' 'a-f')"; \
        if [ -z "$NORMALIZED_SHA256" ]; then \
            echo "Unable to parse a 64-hex jadx SHA256 from the lock file or build arg" >&2; exit 1; \
        fi; \
        mkdir -p /opt/jadx; \
        curl -fsSL -o /tmp/jadx.zip "https://github.com/skylot/jadx/releases/download/v${VERSION}/jadx-${VERSION}.zip"; \
        echo "${NORMALIZED_SHA256}  /tmp/jadx.zip" | sha256sum -c -; \
        unzip -q /tmp/jadx.zip -d /opt/jadx; \
        rm -f /tmp/jadx.zip /tmp/toolchain.lock.json; \
        ln -s /opt/jadx/bin/jadx /usr/local/bin/jadx

WORKDIR /workspace

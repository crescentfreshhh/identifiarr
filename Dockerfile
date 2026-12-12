
ARG NODE_IMAGE=node:22-alpine
ARG PYTHON_IMAGE=python:3.12-slim

# ---------- frontend ----------
FROM ${NODE_IMAGE} AS ui
WORKDIR /ui
COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY frontend/ ./
RUN npm run build

# ---------- python deps ----------
FROM ${PYTHON_IMAGE} AS py
ENV PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1
WORKDIR /src
COPY backend/pyproject.toml ./
COPY backend/identifiarr ./identifiarr
RUN python -m venv /opt/venv && /opt/venv/bin/pip install .

# ---------- runtime ----------
FROM ${PYTHON_IMAGE}
LABEL org.opencontainers.image.title="Identifiarr" \
      org.opencontainers.image.description="Network discovery, device fingerprinting and topology mapping for Unraid" \
      org.opencontainers.image.source="https://github.com/crescentfreshhh/identifiarr" \
      org.opencontainers.image.licenses="MIT"
RUN apt-get update && apt-get install -y --no-install-recommends \
      nmap arp-scan iproute2 iputils-ping tcpdump tini tzdata ca-certificates curl \
    && rm -rf /var/lib/apt/lists/*
COPY --from=py /opt/venv /opt/venv
COPY --from=ui /ui/dist /opt/venv/lib/python3.12/site-packages/identifiarr/static
ENV PATH="/opt/venv/bin:$PATH" \
    PYTHONUNBUFFERED=1 \
    CONFIG_DIR=/config \
    WEBUI_PORT=8484 \
    TZ=UTC
VOLUME ["/config"]
EXPOSE 8484
HEALTHCHECK --interval=30s --timeout=5s --start-period=30s --retries=3 \
  CMD curl -fsS "http://127.0.0.1:${WEBUI_PORT}/healthz" || exit 1
ENTRYPOINT ["/usr/bin/tini", "--"]
CMD ["python", "-m", "identifiarr.main"]

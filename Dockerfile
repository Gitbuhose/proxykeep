# SPDX-License-Identifier: GPL-3.0-or-later
# ProxyKeep container: one process (uvicorn), runs as an unprivileged user, writes only to /data.

FROM python:3.12-slim AS build
WORKDIR /src
COPY pyproject.toml README.md LICENSE ./
COPY proxykeep ./proxykeep
RUN pip wheel --no-cache-dir --wheel-dir /wheels ".[web,mysql]"

FROM python:3.12-slim
ARG VERSION=dev
ARG REVISION=unknown
LABEL org.opencontainers.image.title="ProxyKeep" \
      org.opencontainers.image.description="Companion for Nginx Proxy Manager and AdGuard Home" \
      org.opencontainers.image.licenses="GPL-3.0-or-later" \
      org.opencontainers.image.source="https://github.com/gitbuhose/proxykeep" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${REVISION}"

RUN groupadd --system --gid 10001 proxykeep \
 && useradd --system --uid 10001 --gid 10001 --home-dir /data --no-create-home --shell /usr/sbin/nologin proxykeep \
 && mkdir /data && chown 10001:10001 /data && chmod 700 /data

COPY --from=build /wheels /wheels
RUN pip install --no-cache-dir --no-index --find-links=/wheels "proxykeep[web,mysql]" && rm -rf /wheels

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    DATA_DIR=/data

USER 10001:10001
WORKDIR /data
VOLUME ["/data"]
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
  CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/healthz', timeout=4)"]
CMD ["proxykeep", "serve"]

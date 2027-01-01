# SPDX-License-Identifier: GPL-3.0-or-later
# ProxyKeep container: one process (uvicorn), runs as an unprivileged user, writes only to /data.

# Supply chain: the base image is pinned by digest, every third-party package by version and
# hash (requirements*.txt, made by tools/lock.py). Only wheels are accepted, nothing is built
# from source. Dependabot keeps the digest and the pins current.

FROM python:3.15-slim@sha256:08a4c22c92b79ec821a7ad49768480039ee5b7accac3955228e75366e30abc8e AS build
WORKDIR /src
COPY requirements.txt requirements-build.txt ./
RUN pip download --no-cache-dir --require-hashes --only-binary=:all: --dest /wheels -r requirements.txt \
 && pip install --no-cache-dir --require-hashes --only-binary=:all: -r requirements-build.txt
COPY pyproject.toml README.md LICENSE ./
COPY proxykeep ./proxykeep
RUN pip wheel --no-cache-dir --no-deps --no-build-isolation --wheel-dir /wheels .

FROM python:3.15-slim@sha256:08a4c22c92b79ec821a7ad49768480039ee5b7accac3955228e75366e30abc8e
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
# /wheels holds only the pinned versions and ProxyKeep itself, so nothing else can be picked
RUN pip install --no-cache-dir --no-index --find-links=/wheels "proxykeep[web,mysql]" \
 && pip check && rm -rf /wheels

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    DATA_DIR=/data

USER 10001:10001
WORKDIR /data
VOLUME ["/data"]
EXPOSE 8080 8439
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
  CMD ["proxykeep", "healthcheck"]
CMD ["proxykeep", "serve"]

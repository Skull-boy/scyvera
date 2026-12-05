# syntax=docker/dockerfile:1.7

# All external images use multi-arch index digests (amd64 + arm64). Keep each
# builder on the same Python minor version and libc as its runtime:
# control = Python 3.13 / Debian 13 / glibc; base = Python 3.12 / Debian 13 / glibc;
# base-alpine = Python 3.12 / Alpine 3.23 / musl.
FROM ghcr.io/astral-sh/uv:0.13.9@sha256:d3b601f0c7b118bc1753febf7c41cc80981df678445e0254284eecf84db79a7d AS uv

FROM python:3.13-slim-trixie@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7 AS control-deps
COPY --link --from=uv /uv /usr/local/bin/uv
WORKDIR /build
ENV UV_LINK_MODE=copy \
    UV_PYTHON_DOWNLOADS=never
# Only the lock inputs here: README/LICENSE changes must not invalidate the
# dependency layer.
COPY --link pyproject.toml uv.lock ./
RUN --mount=type=cache,target=/root/.cache/uv \
    uv export --frozen --no-dev --no-emit-project --no-header --no-annotate \
      --output-file /tmp/requirements.txt >/dev/null \
 && uv pip install --python /usr/local/bin/python --target /opt/python/deps \
      --only-binary=:all: --no-compile --require-hashes -r /tmp/requirements.txt \
 && uv pip install --python /usr/local/bin/python \
      --only-binary=:all: setuptools==84.2.1 wheel==0.48.0

FROM control-deps AS control-build
COPY --link pyproject.toml README.md LICENSE ./
COPY --link src ./src
RUN --mount=type=cache,target=/root/.cache/uv \
    uv pip install --python /usr/local/bin/python \
      --no-deps --no-build-isolation --no-compile --target=/opt/python/app . \
 && mkdir -p /rootfs/usr/local/bin /rootfs/work \
 && ln -s /usr/bin/python3 /rootfs/usr/local/bin/python \
 && ln -s /usr/bin/python3 /rootfs/usr/local/bin/python3 \
 && ln -s /usr/bin/python3 /rootfs/usr/local/bin/python3.13

FROM python:3.12-slim-trixie@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016 AS base-deps
COPY --link --from=uv /uv /usr/local/bin/uv
WORKDIR /build
ENV UV_LINK_MODE=copy \
    UV_PYTHON_DOWNLOADS=never
COPY --link pyproject.toml uv.lock ./
RUN --mount=type=cache,target=/root/.cache/uv \
    uv export --frozen --no-dev --no-emit-project --no-header --no-annotate \
      --output-file /tmp/requirements.txt >/dev/null \
 && uv pip install --python /usr/local/bin/python --target /opt/python/deps \
      --only-binary=:all: --no-compile --require-hashes -r /tmp/requirements.txt \
 && uv pip install --python /usr/local/bin/python \
      --only-binary=:all: setuptools==84.2.1 wheel==0.48.0

FROM base-deps AS base-build
COPY --link pyproject.toml README.md LICENSE ./
COPY --link src ./src
RUN --mount=type=cache,target=/root/.cache/uv \
    uv pip install --python /usr/local/bin/python \
      --no-deps --no-build-isolation --no-compile --target=/opt/python/app .

FROM python:3.12-alpine3.23@sha256:9a7b46da82fe49a9118e0aa7e35ac3b831aa53ad4f4ebf3e16654732bc958a62 AS alpine-deps
COPY --link --from=uv /uv /usr/local/bin/uv
WORKDIR /build
ENV UV_LINK_MODE=copy \
    UV_PYTHON_DOWNLOADS=never
# Only the lock inputs here: README/LICENSE changes must not invalidate the
# dependency layer.
COPY --link pyproject.toml uv.lock ./
RUN --mount=type=cache,target=/root/.cache/uv \
    uv export --frozen --no-dev --no-emit-project --no-header --no-annotate \
      --output-file /tmp/requirements.txt >/dev/null \
 && uv pip install --python /usr/local/bin/python --target /opt/python/deps \
      --only-binary=:all: --no-compile --require-hashes -r /tmp/requirements.txt \
 && uv pip install --python /usr/local/bin/python \
      --only-binary=:all: setuptools==84.2.1 wheel==0.48.0

FROM alpine-deps AS alpine-build
COPY --link pyproject.toml README.md LICENSE ./
COPY --link src ./src
RUN --mount=type=cache,target=/root/.cache/uv \
    uv pip install --python /usr/local/bin/python \
      --no-deps --no-build-isolation --no-compile --target=/opt/python/app .

FROM node:22-alpine3.23@sha256:6868d4695b947ee120bffaa463fecd68cde370d7bfec92955e7c8ac576b4f475 AS node-alpine

FROM rust:1.100-alpine3.23@sha256:b9b9d6f45c5f82e9e4fa064028381e9fda9092f38dd880f90d5471355b4711ee AS rust-alpine
WORKDIR /build
# Docs alone are hundreds of MB. Remove them BEFORE copying to the runtime,
# not in a later runtime layer (which would only hide, not remove, the bytes).
RUN --mount=type=cache,target=/etc/apk/cache,sharing=locked \
    apk add binutils \
 && rm -rf /usr/local/rustup/toolchains/*/share/doc \
           /usr/local/rustup/toolchains/*/share/man \
           /usr/local/rustup/downloads /usr/local/rustup/tmp \
 && find /usr/local/rustup/toolchains -type f \( -path '*/bin/*' -o -name '*.so' \) \
      -exec sh -ec 'for file do \
        if readelf -h "$file" >/dev/null 2>&1; then strip --strip-unneeded "$file"; fi; \
      done' sh {} + \
 && strip --strip-unneeded /usr/local/cargo/bin/rustup

FROM node:22-trixie-slim@sha256:f0960f8dc047f358e3fb428f36ccba21732194fa5f0cac849f401e63e62fb9e6 AS node

FROM rust:1.100-slim-trixie@sha256:391b75c3f92c9be38199a8c5b93a4e05394f1b33e288aac99f327706f918a578 AS rust
WORKDIR /build
# Prune and strip the glibc toolchain before copying, just like the musl one.
RUN --mount=type=cache,target=/var/cache/apt,sharing=locked \
    --mount=type=cache,target=/var/lib/apt/lists,sharing=locked \
    rm -f /etc/apt/apt.conf.d/docker-clean \
 && apt-get update \
 && apt-get install -y --no-install-recommends binutils \
 && rm -rf /usr/local/rustup/toolchains/*/share/doc \
           /usr/local/rustup/toolchains/*/share/man \
           /usr/local/rustup/downloads /usr/local/rustup/tmp \
 && find /usr/local/rustup/toolchains -type f \( -path '*/bin/*' -o -name '*.so' \) \
      -exec sh -ec 'for file do \
        if readelf -h "$file" >/dev/null 2>&1; then strip --strip-unneeded "$file"; fi; \
      done' sh {} + \
 && strip --strip-unneeded /usr/local/cargo/bin/rustup

# ---------------------------------------------------------------------------
# control: no shell, pip, package manager, compiler, Node, or Rust. Distroless
# supplies Python, its shared libraries, CA certificates, and a non-root user.
# ---------------------------------------------------------------------------
FROM gcr.io/distroless/python3-debian13:nonroot@sha256:72de1dda9d4c52c370e2ef2d93c28e3e1a8193c92058b7dfa42bace38a83d114 AS control
WORKDIR /work
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    SCYVERA_CONTAINER=1 \
    PYTHONPATH=/opt/python/deps:/opt/python/app \
    PATH=/opt/python/app/bin:/usr/local/bin:/usr/bin:/bin
LABEL org.opencontainers.image.source="https://github.com/Skull-boy/scyvera" \
      org.opencontainers.image.title="Scyvera control plane"
COPY --link --from=control-deps /opt/python/deps /opt/python/deps
COPY --link --from=control-build /opt/python/app /opt/python/app
# Match pip's console-script shebang and preserve `--entrypoint python`.
COPY --link --from=control-build /rootfs/usr/local/bin /usr/local/bin
COPY --link --chown=65532:65532 --from=control-build /rootfs/work /work
COPY --link vectors /opt/scyvera/vectors
USER nonroot:nonroot
ENTRYPOINT ["scyvera"]
CMD ["--help"]

# ---------------------------------------------------------------------------
# base-alpine: opt-in smaller musl image with the same language toolchains.
# ---------------------------------------------------------------------------
FROM python:3.12-alpine3.23@sha256:9a7b46da82fe49a9118e0aa7e35ac3b831aa53ad4f4ebf3e16654732bc958a62 AS base-alpine
WORKDIR /work
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    SCYVERA_CONTAINER=1 \
    PYTHONPATH=/opt/python/deps:/opt/python/app \
    RUSTUP_HOME=/usr/local/rustup \
    CARGO_HOME=/usr/local/cargo \
    PATH=/opt/python/app/bin:/usr/local/cargo/bin:$PATH
LABEL org.opencontainers.image.source="https://github.com/Skull-boy/scyvera" \
      org.opencontainers.image.title="Scyvera universal agent image (Alpine)"
RUN --mount=type=cache,target=/etc/apk/cache,sharing=locked \
    apk add build-base ca-certificates curl git libstdc++ \
 && addgroup -S -g 10001 scyvera \
 && adduser -S -D -u 10001 -G scyvera -h /home/scyvera scyvera \
 && chown scyvera:scyvera /work
COPY --link --from=alpine-deps /opt/python/deps /opt/python/deps
COPY --link --from=alpine-build /opt/python/app /opt/python/app
COPY --link vectors /opt/scyvera/vectors
COPY --link --from=node-alpine /usr/local/bin/node /usr/local/bin/node
COPY --link --from=node-alpine /usr/local/lib/node_modules /usr/local/lib/node_modules
RUN ln -s /usr/local/lib/node_modules/npm/bin/npm-cli.js /usr/local/bin/npm \
 && ln -s /usr/local/lib/node_modules/npm/bin/npx-cli.js /usr/local/bin/npx
# Set ownership while copying: a later recursive chown duplicates the entire
# Rust toolchain in another layer. Only cargo/bin is needed from CARGO_HOME.
COPY --link --chown=10001:10001 --from=rust-alpine /usr/local/rustup /usr/local/rustup
COPY --link --chown=10001:10001 --from=rust-alpine /usr/local/cargo/bin /usr/local/cargo/bin
USER scyvera
RUN python --version && node --version && npm --version \
 && rustc --version && cargo --version
ENTRYPOINT ["scyvera"]
CMD ["--help"]

# ---------------------------------------------------------------------------
# base: the default universal developer/agent image. Debian/glibc supports
# manylinux wheels and glibc binaries; keep it last for builds without --target.
# ---------------------------------------------------------------------------
FROM python:3.12-slim-trixie@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016 AS base
WORKDIR /work
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    SCYVERA_CONTAINER=1 \
    PYTHONPATH=/opt/python/deps:/opt/python/app \
    RUSTUP_HOME=/usr/local/rustup \
    CARGO_HOME=/usr/local/cargo \
    PATH=/opt/python/app/bin:/usr/local/cargo/bin:$PATH
LABEL org.opencontainers.image.source="https://github.com/Skull-boy/scyvera" \
      org.opencontainers.image.title="Scyvera universal agent image (Debian)"
RUN --mount=type=cache,target=/var/cache/apt,sharing=locked \
    --mount=type=cache,target=/var/lib/apt/lists,sharing=locked \
    rm -f /etc/apt/apt.conf.d/docker-clean \
 && apt-get update \
 && apt-get install -y --no-install-recommends \
      build-essential ca-certificates curl git libstdc++6 \
 && groupadd --gid 10001 scyvera \
 && useradd --uid 10001 --gid scyvera --create-home \
      --shell /usr/sbin/nologin scyvera \
 && chown scyvera:scyvera /work
COPY --link --from=base-deps /opt/python/deps /opt/python/deps
COPY --link --from=base-build /opt/python/app /opt/python/app
COPY --link vectors /opt/scyvera/vectors
COPY --link --from=node /usr/local/bin/node /usr/local/bin/node
COPY --link --from=node /usr/local/lib/node_modules /usr/local/lib/node_modules
RUN ln -s /usr/local/lib/node_modules/npm/bin/npm-cli.js /usr/local/bin/npm \
 && ln -s /usr/local/lib/node_modules/npm/bin/npx-cli.js /usr/local/bin/npx
COPY --link --chown=10001:10001 --from=rust /usr/local/rustup /usr/local/rustup
COPY --link --chown=10001:10001 --from=rust /usr/local/cargo/bin /usr/local/cargo/bin
USER scyvera
RUN python --version && node --version && npm --version \
 && rustc --version && cargo --version
ENTRYPOINT ["scyvera"]
CMD ["--help"]

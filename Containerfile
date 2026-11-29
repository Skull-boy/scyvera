# syntax=docker/dockerfile:1.7

# The Node toolchain is copied from the official image instead of being
# installed by a curl-to-shell script. Both stages are Debian bookworm, so the
# binary and the Python base share the same libc and libstdc++.
FROM node:22-bookworm-slim AS node

# ---------------------------------------------------------------------------
# control: the language-neutral control plane (audit, init, validate, lint,
# check, vectors). Small on purpose; no Node, no Rust, no compiler.
# ---------------------------------------------------------------------------
FROM python:3.12-slim-bookworm AS control

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    SCYVERA_CONTAINER=1

RUN groupadd --gid 10001 scyvera \
 && useradd --uid 10001 --gid scyvera --create-home \
      --shell /usr/sbin/nologin scyvera \
 && mkdir -p /work \
 && chown scyvera:scyvera /work

WORKDIR /src
COPY pyproject.toml README.md LICENSE ./
COPY src ./src
RUN pip install . \
 && rm -rf /src

# The conformance suite is data, not a package dependency. Bake it in so
# `scyvera vectors --root /opt/scyvera/vectors` works without a checkout.
COPY vectors /opt/scyvera/vectors

USER scyvera
WORKDIR /work
ENTRYPOINT ["scyvera"]
CMD ["--help"]

# ---------------------------------------------------------------------------
# base: the universal image. Control plane plus Python, Node, and Rust
# toolchains, so `scyvera up` can run an agent in any of the three without the
# user choosing a runtime package.
# ---------------------------------------------------------------------------
FROM control AS base

USER root

RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      build-essential \
      ca-certificates \
      curl \
      git \
 && rm -rf /var/lib/apt/lists/*

# Node + npm from the version-pinned official image. The symlinks mirror the
# layout the official image uses so `npm` and `npx` resolve without a PATH
# surprise. Digest pinning is a follow-up for both base images.
COPY --from=node /usr/local/bin/node /usr/local/bin/node
COPY --from=node /usr/local/lib/node_modules /usr/local/lib/node_modules
RUN ln -sf /usr/local/lib/node_modules/npm/bin/npm-cli.js /usr/local/bin/npm \
 && ln -sf /usr/local/lib/node_modules/npm/bin/npx-cli.js /usr/local/bin/npx

# Rust stable, owned by the runtime user so `cargo build` can write its registry
# cache. rustup verifies its own downloads over TLS, and this is the only
# curl-to-shell step. It is isolated to the build stage and followed by a
# version check, but it is still a build-time trust boundary, not a signed
# artifact; a pinned toolchain image is the follow-up.
ENV RUSTUP_HOME=/usr/local/rustup \
    CARGO_HOME=/usr/local/cargo \
    PATH=/usr/local/cargo/bin:$PATH
RUN curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs \
      | sh -s -- -y --profile minimal --default-toolchain stable \
 && chown -R scyvera:scyvera /usr/local/rustup /usr/local/cargo \
 && rustc --version \
 && cargo --version

USER scyvera
WORKDIR /work
ENTRYPOINT ["scyvera"]
CMD ["--help"]

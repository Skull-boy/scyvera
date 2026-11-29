# syntax=docker/dockerfile:1.7

# Base images are pinned by tag *and* digest. The digest is the multi-arch
# manifest list; bump it deliberately when the tag moves. Every stage is Debian
# bookworm, so the toolchains and the Python base share libc and libstdc++.
#
#   python 3.12-slim-bookworm  sha256:44cf1793efa7c7a476bb0f2cff81443f4a072c90c1cb127e2924933daa3e8c64
#   node   22-bookworm-slim    sha256:be979e5523c76fa4d5ca4ebd3099078f220aa47ec39c48ad5b5df9314debd6eb
#   rust   1.100-slim-bookworm sha256:bb875b0f8ce726053e259034848c471840e96bfe591fd52556178ae9a05e6126
FROM node:22-bookworm-slim@sha256:be979e5523c76fa4d5ca4ebd3099078f220aa47ec39c48ad5b5df9314debd6eb AS node
FROM rust:1.100-slim-bookworm@sha256:bb875b0f8ce726053e259034848c471840e96bfe591fd52556178ae9a05e6126 AS rust

# ---------------------------------------------------------------------------
# control: the language-neutral control plane (audit, init, validate, lint,
# check, vectors). Small on purpose; no Node, no Rust, no compiler.
# ---------------------------------------------------------------------------
FROM python:3.12-slim-bookworm@sha256:44cf1793efa7c7a476bb0f2cff81443f4a072c90c1cb127e2924933daa3e8c64 AS control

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

# Node + npm from the digest-pinned official image. The symlinks mirror the
# layout the official image uses so `npm` and `npx` resolve without a PATH
# surprise.
COPY --from=node /usr/local/bin/node /usr/local/bin/node
COPY --from=node /usr/local/lib/node_modules /usr/local/lib/node_modules
RUN ln -sf /usr/local/lib/node_modules/npm/bin/npm-cli.js /usr/local/bin/npm \
 && ln -sf /usr/local/lib/node_modules/npm/bin/npx-cli.js /usr/local/bin/npx

# Rust 1.100 is copied from the digest-pinned official image instead of running
# a curl-to-shell installer. Copying RUSTUP_HOME and CARGO_HOME preserves the
# rustup proxies; the result is owned by the runtime user so `cargo build` can
# write its registry cache.
ENV RUSTUP_HOME=/usr/local/rustup \
    CARGO_HOME=/usr/local/cargo \
    PATH=/usr/local/cargo/bin:$PATH
COPY --from=rust /usr/local/rustup /usr/local/rustup
COPY --from=rust /usr/local/cargo /usr/local/cargo
RUN chown -R scyvera:scyvera /usr/local/rustup /usr/local/cargo \
 && rustc --version \
 && cargo --version

USER scyvera
WORKDIR /work
ENTRYPOINT ["scyvera"]
CMD ["--help"]

# syntax=docker/dockerfile:1.7
# Scyvera verification template for Docker Agent in Docker Sandboxes (issue #126).
#
# Build through build-template.sh. That script supplies the Scyvera wheel,
# hash-pinned requirements from uv.lock, wrappers, mock endpoint, and probe in
# a temporary build context; this Dockerfile is not meant to be built directly
# from the repository root (whose .dockerignore excludes scripts/).
FROM docker/sandbox-templates:docker-agent@sha256:1a1339d1d4faa42bb9008cb2e042fd48a5a1c3025f1a9fc0deb3782e457942df

USER root

COPY requirements.txt *.whl /tmp/scyvera-build/
COPY wheelhouse/ /tmp/scyvera-build/wheelhouse/
RUN set -eu; \
    if find /tmp/scyvera-build/wheelhouse -type f -name '*.whl' | grep -q .; then \
      python3 -m pip install --no-cache-dir --no-compile \
        --break-system-packages --only-binary=:all: --require-hashes \
        --no-index --find-links /tmp/scyvera-build/wheelhouse \
        -r /tmp/scyvera-build/requirements.txt; \
    else \
      python3 -m pip install --no-cache-dir --no-compile \
        --break-system-packages --only-binary=:all: --require-hashes \
        -r /tmp/scyvera-build/requirements.txt; \
    fi; \
    python3 -m pip install --no-cache-dir --no-compile \
      --break-system-packages --no-deps /tmp/scyvera-build/*.whl; \
    mv /usr/local/bin/scyvera /usr/local/libexec/scyvera; \
    mv /usr/local/bin/docker-agent /usr/local/libexec/docker-agent; \
    find /tmp/scyvera-build -type f -delete; \
    find /tmp/scyvera-build -depth -type d -empty -delete

COPY scyvera-wrapper.sh /usr/local/bin/scyvera
COPY docker-agent-wrapper.sh /usr/local/bin/docker-agent
COPY mock_openai.py /usr/local/libexec/scyvera-sbx-mock.py
COPY probe.py /usr/local/libexec/scyvera-sbx-probe.py
RUN chmod 0755 \
      /usr/local/bin/scyvera \
      /usr/local/bin/docker-agent \
      /usr/local/libexec/scyvera-sbx-mock.py \
      /usr/local/libexec/scyvera-sbx-probe.py

USER agent
WORKDIR /home/agent/workspace

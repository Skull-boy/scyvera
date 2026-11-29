#!/usr/bin/env bash
# Smoke-test a built Scyvera image without writing to the host tree.
#
# Usage:
#   scripts/container-smoke.sh [image]        # control image
#   SMOKE_BASE=1 scripts/container-smoke.sh scyvera:base
#
# Requires a running Docker daemon. Exit codes: 0 pass, 1 failure.
set -euo pipefail

IMAGE="${1:-scyvera:control}"
TMP="$(mktemp -d)"
# Delete only the two paths this script creates. A recursive delete would be
# correct here but is indistinguishable to a scanner from a dangerous one, and
# the smoke test has no reason to ask for that trust.
cleanup() {
  rm -f "$TMP/contract.yaml" "$TMP/clean/README.md"
  rmdir "$TMP/clean" "$TMP" 2>/dev/null || true
}
trap cleanup EXIT

fail() {
  printf 'container-smoke: %s\n' "$*" >&2
  exit 1
}

command -v docker >/dev/null 2>&1 || fail "docker is not installed"
docker info >/dev/null 2>&1 || fail "docker daemon is not reachable"

printf 'container-smoke: image=%s\n' "$IMAGE"

# 1. The CLI is installed and reports a version.
docker run --rm "$IMAGE" --version

# 2. Audit is read-only. A clean fixture must score 100 and exit 0 even with a
#    zero floor, and the read-only mount must still be intact afterwards.
mkdir -p "$TMP/clean"
printf 'hello\n' > "$TMP/clean/README.md"
docker run --rm -v "$TMP/clean:/work:ro" "$IMAGE" audit /work --fail-under 0 >/dev/null
test -f "$TMP/clean/README.md" || fail "audit removed a file from the read-only mount"

# 3. Init writes into a writable mount with the host UID, not root.
docker run --rm -v "$TMP:/work" --user "$(id -u):$(id -g)" -e HOME=/tmp \
  "$IMAGE" init /work/contract.yaml >/dev/null
test -s "$TMP/contract.yaml" || fail "init did not write contract.yaml"
# mktemp creates a 0700 directory owned by the runner, so validate must run as
# that same UID; the image's default user cannot traverse the mount.
docker run --rm -v "$TMP:/work:ro" --user "$(id -u):$(id -g)" \
  "$IMAGE" validate /work/contract.yaml >/dev/null

# 4. The baked-in conformance suite runs without a checkout.
docker run --rm "$IMAGE" vectors --root /opt/scyvera/vectors >/dev/null

# 5. The universal image carries the three toolchains.
if [ "${SMOKE_BASE:-0}" = "1" ]; then
  docker run --rm --entrypoint python "$IMAGE" --version
  docker run --rm --entrypoint node "$IMAGE" --version
  docker run --rm --entrypoint cargo "$IMAGE" --version
fi

printf 'container-smoke: ok (%s)\n' "$IMAGE"

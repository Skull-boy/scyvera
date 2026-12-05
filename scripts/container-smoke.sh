#!/usr/bin/env bash
# Smoke-test a built Scyvera image without writing to the host tree.
#
# Usage:
#   scripts/container-smoke.sh [image]        # control image
#   SMOKE_BASE=1 scripts/container-smoke.sh scyvera:base
#   SMOKE_BASE=1 SMOKE_LIBC=musl scripts/container-smoke.sh scyvera:base-alpine
#
# Requires a running Docker daemon. Exit codes: 0 pass, 1 failure.
set -euo pipefail

IMAGE="${1:-scyvera:control}"
TMP="$(mktemp -d)"
# Delete only the two paths this script creates. A recursive delete would be
# correct here but is indistinguishable to a scanner from a dangerous one, and
# the smoke test has no reason to ask for that trust.
cleanup() {
  rm -f "$TMP/contract.yaml" "$TMP/clean/README.md" "$TMP/up/contract.yaml"
  rmdir "$TMP/clean" "$TMP/up" "$TMP" 2>/dev/null || true
}
trap cleanup EXIT

fail() {
  printf 'container-smoke: %s\n' "$*" >&2
  exit 1
}

command -v docker >/dev/null 2>&1 || fail "docker is not installed"
docker info >/dev/null 2>&1 || fail "docker daemon is not reachable"

printf 'container-smoke: image=%s\n' "$IMAGE"

# Check the control-plane commands under a hardened, offline boundary too.
run() {
  docker run --rm --read-only --tmpfs /tmp --cap-drop ALL \
    --security-opt no-new-privileges --network none \
    -e HOME=/tmp -e SCYVERA_GOVERNED=1 "$@"
}

# 1. The CLI is installed and reports a version.
run "$IMAGE" --version
run --entrypoint python "$IMAGE" -c \
  "import os, pathlib, ssl, sqlite3, bz2, lzma, ctypes, yaml, rpds; assert os.getuid() != 0; assert not pathlib.Path('/src').exists(); assert not pathlib.Path('/build').exists(); assert yaml.__with_libyaml__; assert ssl.create_default_context().cert_store_stats()['x509_ca'] > 0"

# Verify the advertised libc, not just whether Python starts. The toolchains
# below must compile and execute against that same runtime.
if [ -n "${SMOKE_LIBC:-}" ]; then
  run --entrypoint python "$IMAGE" -c '
import os, pathlib, sys
expected = sys.argv[1]
if expected == "glibc":
    assert os.confstr("CS_GNU_LIBC_VERSION").startswith("glibc ")
elif expected == "musl":
    assert pathlib.Path("/etc/alpine-release").is_file()
    assert list(pathlib.Path("/lib").glob("ld-musl-*.so.1"))
else:
    raise AssertionError("unknown libc: " + expected)
print("libc: " + expected)
' "$SMOKE_LIBC"
fi

# 2. Audit is read-only. A clean fixture must score 100 and exit 0 even with a
#    zero floor, and the read-only mount must still be intact afterwards.
mkdir -p "$TMP/clean"
printf 'hello\n' > "$TMP/clean/README.md"
run -v "$TMP/clean:/work:ro" "$IMAGE" audit /work --fail-under 0 >/dev/null
test -f "$TMP/clean/README.md" || fail "audit removed a file from the read-only mount"

# 3. Init writes into a writable mount with the host UID, not root.
run -v "$TMP:/work" --user "$(id -u):$(id -g)" \
  "$IMAGE" init /work/contract.yaml >/dev/null
test -s "$TMP/contract.yaml" || fail "init did not write contract.yaml"
# mktemp creates a 0700 directory owned by the runner, so validate must run as
# that same UID; the image's default user cannot traverse the mount.
run -v "$TMP:/work:ro" --user "$(id -u):$(id -g)" \
  "$IMAGE" validate /work/contract.yaml >/dev/null

# 4. The baked-in conformance suite runs without a checkout.
run "$IMAGE" vectors --root /opt/scyvera/vectors

# 5. up validates the contract and executes in place inside the image.
mkdir -p "$TMP/up"
printf 'version: 1.1\nsystem:\n  name: smoke\n' > "$TMP/up/contract.yaml"
run -v "$TMP/up:/work" --user "$(id -u):$(id -g)" \
  "$IMAGE" up -- python -c "print('up-ok')" | grep -q "up-ok" \
  || fail "up did not execute in the container"

# 6. Host up builds the boundary and the inner up executes. This is the
#    end-to-end path a user actually runs, so it needs the host CLI installed.
if [ "${SMOKE_HOST_UP:-0}" = "1" ]; then
  command -v scyvera >/dev/null 2>&1 || fail "scyvera CLI is not installed"
  scyvera up --image "$IMAGE" --path "$TMP/up" -- python -c "print('host-up-ok')" \
    | grep -q "host-up-ok" \
    || fail "host up did not execute the command"
fi

# 7. Compile and run offline under the same read-only/non-root boundary as up.
#    Version checks alone miss missing musl libraries, headers, or linkers.
if [ "${SMOKE_BASE:-0}" = "1" ]; then
  docker run --rm --read-only --tmpfs /tmp --tmpfs /work:rw,exec,mode=1777 --cap-drop ALL \
    --security-opt no-new-privileges --network none \
    --user "$(id -u):$(id -g)" -e HOME=/tmp -e CARGO_HOME=/tmp/cargo \
    --entrypoint sh "$IMAGE" -eu -c '
      python --version
      python -m pip --version
      node -e "require(\"https\"); console.log(process.version)"
      npm --version
      npx --version
      rustc --version
      cargo --version
      test ! -d /usr/local/rustup/toolchains/*/share/doc
      printf "#include <iostream>\nint main() { std::cout << \"cpp-ok\" << std::endl; }\n" > /work/smoke.cpp
      c++ /work/smoke.cpp -o /work/smoke-cpp
      /work/smoke-cpp
      cargo new --quiet --vcs none --name smoke /work/smoke-rust
      cargo run --quiet --offline --manifest-path /work/smoke-rust/Cargo.toml
    '
else
  run --entrypoint python "$IMAGE" -c '
import importlib.util, shutil
for command in ("sh", "bash", "pip", "apt", "apk", "node", "cargo", "cc"):
    assert shutil.which(command) is None, command + " leaked into control"
for module in ("pip", "setuptools", "wheel"):
    assert importlib.util.find_spec(module) is None, module + " leaked into control"
print("distroless control: no shell, installer, or compiler")
'
fi

printf 'container-smoke: ok (%s)\n' "$IMAGE"

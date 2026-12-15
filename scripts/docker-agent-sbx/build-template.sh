#!/usr/bin/env bash
# Build the Scyvera Docker Sandboxes verification template image.
#
# The build context is assembled in a temporary directory so the repository's
# .dockerignore allowlist does not need to be widened. Dependencies come from
# uv.lock as hash-pinned requirements; set SCYVERA_SBX_WHEELHOUSE to a directory
# of pre-downloaded wheels for an offline image build.
#
# Usage:
#   bash scripts/docker-agent-sbx/build-template.sh [--image TAG] [--wheel PATH]
#                                                   [--no-self-check]
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
IMAGE="${SCYVERA_SBX_TEMPLATE_IMAGE:-scyvera-sbx-verify:local}"
WHEEL=""
SELF_CHECK=1

usage() {
  sed -n '2,11p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'
}

fail() {
  printf 'docker-agent-sbx build: %s\n' "$*" >&2
  exit 1
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --image)
      [[ $# -ge 2 ]] || fail "--image requires a value"
      IMAGE="$2"
      shift 2
      ;;
    --wheel)
      [[ $# -ge 2 ]] || fail "--wheel requires a path"
      WHEEL="$2"
      shift 2
      ;;
    --no-self-check)
      SELF_CHECK=0
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      fail "unknown argument: $1"
      ;;
  esac
done

command -v docker >/dev/null 2>&1 || fail "docker is not installed"
docker info >/dev/null 2>&1 || fail "docker daemon is not reachable"
command -v uv >/dev/null 2>&1 || fail "uv is required to build the Scyvera wheel and requirements"

CTX="$(mktemp -d "${TMPDIR:-/tmp}/scyvera-sbx-build.XXXXXX")"
cleanup() {
  find "$CTX" -type f -delete 2>/dev/null || true
  find "$CTX" -depth -type d -empty -delete 2>/dev/null || true
}
trap cleanup EXIT

printf 'docker-agent-sbx build: preparing build context\n'
if [[ -n "$WHEEL" ]]; then
  [[ -f "$WHEEL" && "$WHEEL" == *.whl ]] || fail "--wheel must name a .whl file"
  cp "$WHEEL" "$CTX/$(basename "$WHEEL")"
else
  (
    cd "$ROOT"
    uv build --wheel --out-dir "$CTX" >/dev/null
  )
fi

(
  cd "$ROOT"
  uv export --frozen --no-dev --no-emit-project --no-header \
    --output-file "$CTX/requirements.txt" >/dev/null
)

cp "$HERE/Dockerfile" "$HERE/scyvera-wrapper.sh" \
  "$HERE/docker-agent-wrapper.sh" "$HERE/mock_openai.py" "$HERE/probe.py" "$CTX/"
mkdir -p "$CTX/wheelhouse"
: > "$CTX/wheelhouse/.keep"
if [[ -n "${SCYVERA_SBX_WHEELHOUSE:-}" ]]; then
  [[ -d "$SCYVERA_SBX_WHEELHOUSE" ]] || fail "SCYVERA_SBX_WHEELHOUSE is not a directory"
  cp "$SCYVERA_SBX_WHEELHOUSE"/*.whl "$CTX/wheelhouse/" 2>/dev/null || true
fi
chmod 0755 "$CTX/scyvera-wrapper.sh" "$CTX/docker-agent-wrapper.sh" \
  "$CTX/mock_openai.py" "$CTX/probe.py"

printf 'docker-agent-sbx build: building %s\n' "$IMAGE"
DOCKER_BUILDKIT=1 docker build \
  --file "$CTX/Dockerfile" \
  --tag "$IMAGE" \
  "$CTX"

if [[ "$SELF_CHECK" -eq 1 ]]; then
  printf 'docker-agent-sbx build: running self-check in the template\n'
  docker run --rm --entrypoint scyvera "$IMAGE" self-check
  docker run --rm --entrypoint docker-agent "$IMAGE" version >/dev/null
fi

printf 'docker-agent-sbx build: built %s\n' "$IMAGE"

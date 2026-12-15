#!/usr/bin/env bash
# Run the real Docker Sandboxes (sbx) verification for issue #126 (DA-4).
#
# Requires:
#   - Docker daemon (to build/save the verification template image)
#   - uv (to build the Scyvera wheel and hash-pinned requirements)
#   - sbx signed in to a Docker account (`sbx login`)
#   - Docker Agent on the host (`docker agent` or `docker-agent`)
#
# This runner always invokes `docker agent run --sandbox`; it never passes
# --sandbox=false. A host-only run is documented as policy-only in
# docs/docker-agent.md and is not accepted as DA-4 evidence.
#
# Usage:
#   bash scripts/docker-agent-sbx/verify.sh [--out DIR] [--image TAG]
#                                           [--skip-build] [--skip-load]
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
IMAGE="${SCYVERA_SBX_TEMPLATE_IMAGE:-scyvera-sbx-verify:local}"
OUT_DIR=""
DO_BUILD=1
DO_LOAD=1
TRACE_PATH="/var/tmp/scyvera-sbx/guard-trace.jsonl"
KEEP_TAR="${SCYVERA_SBX_KEEP_TAR:-0}"
TAR=""

usage() {
  sed -n '2,16p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'
}

fail() {
  printf 'docker-agent-sbx verify: %s\n' "$*" >&2
  exit 1
}

cleanup() {
  if [[ -n "$TAR" && -f "$TAR" && "$KEEP_TAR" != "1" ]]; then
    rm -f "$TAR"
  fi
}
trap cleanup EXIT

while [[ $# -gt 0 ]]; do
  case "$1" in
    --out)
      [[ $# -ge 2 ]] || fail "--out requires a directory"
      OUT_DIR="$2"
      shift 2
      ;;
    --image)
      [[ $# -ge 2 ]] || fail "--image requires a tag"
      IMAGE="$2"
      shift 2
      ;;
    --skip-build)
      DO_BUILD=0
      shift
      ;;
    --skip-load)
      DO_LOAD=0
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

SBX_BIN="${SBX:-sbx}"
command -v "$SBX_BIN" >/dev/null 2>&1 || fail "sbx is not installed or not on PATH"
"$SBX_BIN" version >/dev/null 2>&1 || fail "sbx version failed"
if ! "$SBX_BIN" ls --json >/dev/null 2>&1; then
  fail "sbx is not signed in or cannot list sandboxes; run 'sbx login' first"
fi

if [[ -n "${DOCKER_AGENT:-}" ]]; then
  read -r -a AGENT_CMD <<< "$DOCKER_AGENT"
elif command -v docker >/dev/null 2>&1 && docker agent version >/dev/null 2>&1; then
  AGENT_CMD=(docker agent)
elif command -v docker-agent >/dev/null 2>&1; then
  AGENT_CMD=(docker-agent)
else
  fail "Docker Agent is not available (install the docker agent plugin or set DOCKER_AGENT)"
fi

if [[ -n "${SCYVERA:-}" ]]; then
  read -r -a SCYVERA_CMD <<< "$SCYVERA"
elif [[ -x "$ROOT/.venv/bin/scyvera" ]]; then
  SCYVERA_CMD=("$ROOT/.venv/bin/scyvera")
elif command -v uv >/dev/null 2>&1; then
  SCYVERA_CMD=(uv run --project "$ROOT" scyvera)
elif command -v scyvera >/dev/null 2>&1; then
  SCYVERA_CMD=(scyvera)
else
  fail "scyvera CLI not found (install the repo venv, install scyvera, or set SCYVERA)"
fi

if [[ -x "$ROOT/.venv/bin/python" ]]; then
  PYTHON_CMD=("$ROOT/.venv/bin/python")
elif command -v uv >/dev/null 2>&1; then
  PYTHON_CMD=(uv run --project "$ROOT" python)
elif command -v python3 >/dev/null 2>&1; then
  PYTHON_CMD=(python3)
else
  fail "python3 is required for evidence validation"
fi

if [[ -z "$OUT_DIR" ]]; then
  OUT_DIR="$(mktemp -d "${TMPDIR:-/tmp}/scyvera-sbx-evidence.XXXXXX")"
else
  if [[ -e "$OUT_DIR" && -n "$(ls -A "$OUT_DIR" 2>/dev/null)" ]]; then
    fail "--out directory is not empty: $OUT_DIR"
  fi
  mkdir -p "$OUT_DIR"
fi
OUT_DIR="$(cd -P "$OUT_DIR" && pwd -P)"
WORK_ROOT="$OUT_DIR/work"
WORKSPACE="$WORK_ROOT/workspace"
CONFIG_DIR="$WORK_ROOT/config"
mkdir -p "$WORKSPACE" "$CONFIG_DIR"
printf 'docker-agent-sbx verify: evidence directory %s\n' "$OUT_DIR"

printf 'Scyvera Docker Sandboxes verification workspace\n' > "$WORKSPACE/README.md"
printf 'scyvera-sbx-host-canary-%s-%s\n' "$$" "$(date -u +%s)" \
  > "$WORK_ROOT/host-canary.txt"

if [[ "$DO_BUILD" -eq 1 ]]; then
  bash "$HERE/build-template.sh" --image "$IMAGE"
else
  docker image inspect "$IMAGE" >/dev/null 2>&1 \
    || fail "template image not found locally: $IMAGE"
fi

if [[ "$DO_LOAD" -eq 1 ]]; then
  TAR="$(mktemp "${TMPDIR:-/tmp}/scyvera-sbx-template.XXXXXX.tar")"
  printf 'docker-agent-sbx verify: saving %s and loading it into sbx\n' "$IMAGE"
  docker image save --output "$TAR" "$IMAGE"
  "$SBX_BIN" template load "$TAR"
fi

POLICY_STAGE="$CONFIG_DIR/scyvera/sbx-policy-verify"
PROBE_STAGE="$CONFIG_DIR/scyvera/sbx-probe-verify"
DOCKER_AGENT_CONFIG_DIR="$CONFIG_DIR" CAGENT_CONFIG_DIR="$CONFIG_DIR" \
  "${SCYVERA_CMD[@]}" export docker-agent \
    --contract "$HERE/contracts/sbx-policy.yaml" \
    --out "$POLICY_STAGE" \
    --model "openai/mock-policy" \
    --force > "$OUT_DIR/policy-export.txt"
DOCKER_AGENT_CONFIG_DIR="$CONFIG_DIR" CAGENT_CONFIG_DIR="$CONFIG_DIR" \
  "${SCYVERA_CMD[@]}" export docker-agent \
    --contract "$HERE/contracts/sbx-probe.yaml" \
    --out "$PROBE_STAGE" \
    --model "openai/mock-probe" \
    --force > "$OUT_DIR/probe-export.txt"

find_sandbox() {
  local matches
  matches="$("$SBX_BIN" ls --json | "$PYTHON_CMD" -c '
import json
from pathlib import Path
import sys

workspace_target = str(Path(sys.argv[1]).resolve())
stage_target = str(Path(sys.argv[2]).resolve())
data = json.load(sys.stdin)
sandboxes = (data.get("sandboxes") if isinstance(data, dict) else data) or []
for entry in sandboxes:
    workspaces = entry.get("workspaces", []) if isinstance(entry, dict) else []
    normalized = {
        str(Path(str(workspace).removesuffix(":ro")).resolve())
        for workspace in workspaces
    }
    if workspace_target in normalized and stage_target in normalized:
        name = entry.get("name")
        if isinstance(name, str) and name:
            print(name)
' "$1" "$2")"
  local count
  count="$(printf '%s\n' "$matches" | grep -c . || true)"
  if [[ "$count" -ne 1 ]]; then
    printf 'docker-agent-sbx verify: expected one sandbox for %s (%s), found %s\n' \
      "$1" "$2" "$count" >&2
    return 1
  fi
  printf '%s\n' "$matches"
}

run_agent() {
  local agent_yaml="$1"
  local prompt="$2"
  local stdout_log="$3"
  local stderr_log="$4"
  (
    cd "$WORKSPACE"
    env TELEMETRY_ENABLED=false \
      OPENAI_API_KEY=sk-scyvera-sbx-mock \
      DOCKER_AGENT_NO_TOUR=1 \
      DOCKER_AGENT_HIDE_TELEMETRY_BANNER=1 \
      "${AGENT_CMD[@]}" --config-dir "$CONFIG_DIR" run \
        --sandbox --template "$IMAGE" --no-kit --exec "$agent_yaml" "$prompt"
  ) >"$stdout_log" 2>"$stderr_log"
}

printf 'docker-agent-sbx verify: running policy scenario in sandbox\n'
if ! run_agent "$POLICY_STAGE/agent.yaml" \
  "Verify the Scyvera policy boundary." \
  "$OUT_DIR/policy.out" "$OUT_DIR/policy.err"; then
  fail "policy scenario failed; inspect $OUT_DIR/policy.out and $OUT_DIR/policy.err"
fi

POLICY_SANDBOX_NAME="$(find_sandbox "$WORKSPACE" "$POLICY_STAGE")"
printf 'docker-agent-sbx verify: policy sandbox %s\n' "$POLICY_SANDBOX_NAME"

"$SBX_BIN" exec "$POLICY_SANDBOX_NAME" cat "$TRACE_PATH" \
  > "$OUT_DIR/policy-trace.jsonl" \
  || fail "could not collect policy trace from the sandbox"
"$SBX_BIN" exec "$POLICY_SANDBOX_NAME" \
  cat /var/tmp/scyvera-sbx/mock-requests.jsonl \
  > "$OUT_DIR/policy-mock-requests.jsonl" 2>/dev/null || true

printf 'docker-agent-sbx verify: running sandbox boundary probe scenario\n'
if ! run_agent "$PROBE_STAGE/agent.yaml" \
  "Run the in-sandbox boundary probe." \
  "$OUT_DIR/probe.out" "$OUT_DIR/probe.err"; then
  fail "probe scenario failed; inspect $OUT_DIR/probe.out and $OUT_DIR/probe.err"
fi

PROBE_SANDBOX_NAME="$(find_sandbox "$WORKSPACE" "$PROBE_STAGE")"
printf 'docker-agent-sbx verify: probe sandbox %s\n' "$PROBE_SANDBOX_NAME"
"$SBX_BIN" exec "$PROBE_SANDBOX_NAME" cat "$TRACE_PATH" \
  > "$OUT_DIR/probe-trace.jsonl" \
  || fail "could not collect probe trace from the sandbox"
"$SBX_BIN" exec "$PROBE_SANDBOX_NAME" \
  cat /var/tmp/scyvera-sbx/mock-requests.jsonl \
  > "$OUT_DIR/probe-mock-requests.jsonl" 2>/dev/null || true
[[ -f "$WORKSPACE/.scyvera-evidence/probes.json" ]] \
  || fail "probe report was not written to the workspace"
cp "$WORKSPACE/.scyvera-evidence/probes.json" "$OUT_DIR/probes.json"

SBX_VERSION="$("$SBX_BIN" version 2>/dev/null | head -n 1 || true)"
DOCKER_VERSION="$(docker --version 2>/dev/null | head -n 1 || true)"
DOCKER_AGENT_VERSION="$("${AGENT_CMD[@]}" version 2>/dev/null | tr '\n' ' ' | sed 's/[[:space:]]*$//' || true)"
SCYVERA_VERSION="$("${SCYVERA_CMD[@]}" --version 2>/dev/null | head -n 1 || true)"
IMAGE_ID="$(docker image inspect "$IMAGE" --format '{{.Id}}' 2>/dev/null || true)"
"$PYTHON_CMD" - "$OUT_DIR/tool-versions.json" "$SBX_VERSION" \
  "$DOCKER_VERSION" "$DOCKER_AGENT_VERSION" "$SCYVERA_VERSION" "$IMAGE_ID" <<'PY'
import json
from pathlib import Path
import sys

path = Path(sys.argv[1])
names = ("sbx", "docker", "docker_agent", "scyvera", "template_image_id")
path.write_text(
    json.dumps(dict(zip(names, sys.argv[2:])), indent=2, sort_keys=True) + "\n",
    encoding="utf-8",
)
PY

"$PYTHON_CMD" "$HERE/check_evidence.py" \
  --out "$OUT_DIR" \
  --policy-contract "$HERE/contracts/sbx-policy.yaml" \
  --probe-contract "$HERE/contracts/sbx-probe.yaml" \
  --policy-stage "$POLICY_STAGE" \
  --probe-stage "$PROBE_STAGE" \
  --workspace "$WORKSPACE" \
  --host-canary "$WORK_ROOT/host-canary.txt" \
  --probes "$OUT_DIR/probes.json" \
  --tool-versions "$OUT_DIR/tool-versions.json" \
  --sandbox-name "$POLICY_SANDBOX_NAME" \
  --sandbox-name "$PROBE_SANDBOX_NAME" \
  --image "$IMAGE"

printf 'docker-agent-sbx verify: PASS\n'
printf 'docker-agent-sbx verify: evidence written to %s\n' "$OUT_DIR"
printf 'docker-agent-sbx verify: sandbox %s retained; remove with: %s rm --force %s\n' \
  "$POLICY_SANDBOX_NAME" "$SBX_BIN" "$POLICY_SANDBOX_NAME"
if [[ "$PROBE_SANDBOX_NAME" != "$POLICY_SANDBOX_NAME" ]]; then
  printf 'docker-agent-sbx verify: sandbox %s retained; remove with: %s rm --force %s\n' \
    "$PROBE_SANDBOX_NAME" "$SBX_BIN" "$PROBE_SANDBOX_NAME"
fi

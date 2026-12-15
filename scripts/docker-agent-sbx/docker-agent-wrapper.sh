#!/bin/sh
# docker-agent wrapper installed in the Docker Sandboxes verification template.
#
# Docker Agent's outer process runs `docker-agent` inside the VM with
# --sandbox=false as a recursion guard. Before that inner run starts, this
# wrapper lazily launches the scripted OpenAI-compatible endpoint bound to VM
# loopback and points the inner agent at it. The endpoint is selected by the
# model name in the generated config (openai/mock-policy or openai/mock-probe).
set -eu

state_dir=/var/tmp/scyvera-sbx
mock_port=18799
mock_script=/usr/local/libexec/scyvera-sbx-mock.py
real_binary=/usr/local/libexec/docker-agent

mock_ready() {
  python3 -c '
import sys
import urllib.request

try:
    response = urllib.request.urlopen(
        "http://127.0.0.1:%s/health" % sys.argv[1], timeout=1
    )
    body = response.read().strip()
except Exception:
    raise SystemExit(1)
raise SystemExit(0 if body == b"scyvera-sbx-mock" else 1)
' "$mock_port" >/dev/null 2>&1
}

if [ "${1:-}" = "run" ]; then
  mkdir -p "$state_dir"
  if ! mock_ready; then
    nohup python3 "$mock_script" --host 127.0.0.1 --port "$mock_port" \
      --state-dir "$state_dir" </dev/null >>"$state_dir/mock.log" 2>&1 &
    attempt=0
    while [ "$attempt" -lt 50 ]; do
      if mock_ready; then
        break
      fi
      attempt=$((attempt + 1))
      sleep 0.1
    done
    if ! mock_ready; then
      printf 'scyvera-sbx: mock endpoint failed to start; see %s/mock.log\n' \
        "$state_dir" >&2
      exit 1
    fi
  fi

  export OPENAI_BASE_URL="http://127.0.0.1:${mock_port}/v1"
  export OPENAI_API_KEY="sk-scyvera-sbx-mock"
  export TELEMETRY_ENABLED="false"
  export DOCKER_AGENT_NO_TOUR="1"
  export DOCKER_AGENT_HIDE_TELEMETRY_BANNER="1"
fi

exec "$real_binary" "$@"

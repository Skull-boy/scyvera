#!/bin/sh
# Scyvera CLI wrapper installed in the Docker Sandboxes verification template.
#
# The generated agent.yaml invokes `scyvera tool-guard` without --trace so it
# stays a normal exporter artifact. In the verification VM this wrapper records
# every guard decision to a fixed path that the host runner collects with
# `sbx exec`. Callers that already passed --trace keep their own trace path.
set -eu

trace_dir=/var/tmp/scyvera-sbx
trace_file=$trace_dir/guard-trace.jsonl
is_guard=0
has_trace=0

for arg do
  case "$arg" in
    tool-guard)
      is_guard=1
      ;;
    --trace|--trace=*)
      has_trace=1
      ;;
  esac
done

if [ "$is_guard" -eq 1 ] && [ "$has_trace" -eq 0 ]; then
  mkdir -p "$trace_dir" 2>/dev/null || true
  exec /usr/local/libexec/scyvera "$@" --trace "$trace_file"
fi

exec /usr/local/libexec/scyvera "$@"

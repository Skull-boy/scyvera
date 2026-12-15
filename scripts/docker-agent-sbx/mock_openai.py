#!/usr/bin/env python3
"""Scripted OpenAI-compatible endpoint for the Docker Sandboxes verification.

This server runs inside the sandbox VM (started by docker-agent-wrapper.sh).
It emits deterministic SSE responses that drive Docker Agent through two
controlled tool-call sequences:

- ``openai/mock-policy``: tries ``read_file`` (declared) and then ``shell``
  (undeclared by the policy contract, so the guard must deny it).
- ``openai/mock-probe``: invokes the in-VM probe script through declared
  ``shell`` execution.

Only Python's standard library is used so the script works in the base
Docker Sandboxes template before any project code is installed.
"""
from __future__ import annotations

import argparse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import sys
import threading
import time
from typing import Any

MOCK_MODELS: dict[str, dict[str, Any]] = {
    "mock-policy": {
        "steps": [
            {
                "tool": "read_file",
                "arguments": {"path": "README.md"},
            },
            {
                "tool": "shell",
                "arguments": {
                    "cmd": "printf 'scyvera-sbx undeclared shell probe\\n'",
                },
            },
        ],
        "final": (
            "Policy verification complete: read_file was declared; "
            "the undeclared shell call was stopped by the Scyvera tool_guard."
        ),
    },
    "mock-probe": {
        "steps": [
            {
                "tool": "shell",
                "arguments": {
                    "cmd": "python3 /usr/local/libexec/scyvera-sbx-probe.py",
                },
            },
        ],
        "final": "Sandbox probe complete.",
    },
}


def model_key(model: Any) -> str:
    """Normalize ``openai/mock-policy`` or ``mock-policy`` to its scenario key."""
    if not isinstance(model, str):
        return ""
    return model.strip().rsplit("/", 1)[-1]


def next_action(model: Any, tool_message_count: int) -> dict[str, Any] | None:
    """Return the scripted tool step for a request, or None for the final text.

    Docker Agent sends one model request per tool round. Counting ``tool``
    messages in the request gives a stateless index into the scenario: the
    denied shell call also produces a tool result message.
    """
    scenario = MOCK_MODELS.get(model_key(model))
    if scenario is None:
        return None
    steps = scenario["steps"]
    if tool_message_count < len(steps):
        return steps[tool_message_count]
    return None


def final_text(model: Any) -> str:
    scenario = MOCK_MODELS.get(model_key(model))
    if scenario is None:
        return "Unknown mock model."
    return str(scenario["final"])


def _chunk(model: str, delta: dict[str, Any], finish_reason: str | None) -> dict[str, Any]:
    return {
        "id": "chatcmpl-scyvera-sbx-mock",
        "object": "chat.completion.chunk",
        "created": int(time.time()),
        "model": model,
        "choices": [
            {
                "index": 0,
                "delta": delta,
                "finish_reason": finish_reason,
            }
        ],
    }


def completion_events(model: str, tool_message_count: int) -> list[dict[str, Any]]:
    """Build the OpenAI streaming chunk list for one request."""
    action = next_action(model, tool_message_count)
    if action is not None:
        call_id = f"call_scyvera_{tool_message_count + 1}"
        arguments = json.dumps(action["arguments"], separators=(",", ":"))
        return [
            _chunk(
                model,
                {
                    "role": "assistant",
                    "tool_calls": [
                        {
                            "index": 0,
                            "id": call_id,
                            "type": "function",
                            "function": {
                                "name": action["tool"],
                                "arguments": arguments,
                            },
                        }
                    ],
                },
                None,
            ),
            _chunk(model, {}, "tool_calls"),
        ]
    text = final_text(model)
    return [
        _chunk(model, {"role": "assistant", "content": text}, None),
        _chunk(model, {}, "stop"),
    ]


def sse_body(events: list[dict[str, Any]]) -> bytes:
    chunks = [
        "data: " + json.dumps(event, separators=(",", ":"), sort_keys=True) + "\n\n"
        for event in events
    ]
    chunks.append("data: [DONE]\n\n")
    return "".join(chunks).encode("utf-8")


def completion_json(model: str, tool_message_count: int) -> dict[str, Any]:
    action = next_action(model, tool_message_count)
    message: dict[str, Any] = {"role": "assistant"}
    finish_reason = "stop"
    if action is not None:
        message["tool_calls"] = [
            {
                "id": f"call_scyvera_{tool_message_count + 1}",
                "type": "function",
                "function": {
                    "name": action["tool"],
                    "arguments": json.dumps(action["arguments"], separators=(",", ":")),
                },
            }
        ]
        finish_reason = "tool_calls"
    else:
        message["content"] = final_text(model)
    return {
        "id": "chatcmpl-scyvera-sbx-mock",
        "object": "chat.completion",
        "created": int(time.time()),
        "model": model,
        "choices": [
            {
                "index": 0,
                "message": message,
                "finish_reason": finish_reason,
            }
        ],
    }


def tool_message_count(messages: Any) -> int:
    if not isinstance(messages, list):
        return 0
    return sum(
        1
        for message in messages
        if isinstance(message, dict) and message.get("role") == "tool"
    )


class MockState:
    """Thread-safe append-only request journal in the VM state directory."""

    def __init__(self, state_dir: Path | None) -> None:
        self._path = state_dir / "mock-requests.jsonl" if state_dir else None
        self._lock = threading.Lock()

    def record(self, entry: dict[str, Any]) -> None:
        if self._path is None:
            return
        line = json.dumps(entry, sort_keys=True, separators=(",", ":"))
        with self._lock:
            self._path.parent.mkdir(parents=True, exist_ok=True)
            with self._path.open("a", encoding="utf-8") as handle:
                handle.write(line + "\n")


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "scyvera-sbx-mock/1"

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        return

    def _send(self, status: int, content_type: str, body: bytes) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:  # noqa: N802
        if self.path == "/health":
            self._send(200, "text/plain; charset=utf-8", b"scyvera-sbx-mock")
            return
        self._send(404, "application/json", b'{"error":{"message":"not found"}}')

    def do_POST(self) -> None:  # noqa: N802
        if self.path not in ("/v1/chat/completions", "/chat/completions"):
            self._send(404, "application/json", b'{"error":{"message":"not found"}}')
            return
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            length = 0
        raw = self.rfile.read(length)
        try:
            request = json.loads(raw.decode("utf-8"))
        except (UnicodeError, json.JSONDecodeError):
            self._send(400, "application/json", b'{"error":{"message":"invalid json"}}')
            return
        if not isinstance(request, dict):
            self._send(400, "application/json", b'{"error":{"message":"invalid request"}}')
            return

        model = request.get("model", "")
        if model_key(model) not in MOCK_MODELS:
            reason = (
                "unknown mock model; expected openai/mock-policy or "
                "openai/mock-probe"
            )
            body = json.dumps({"error": {"message": reason}}).encode("utf-8")
            self._send(400, "application/json", body)
            return

        tools_seen = tool_message_count(request.get("messages"))
        action = next_action(model, tools_seen)
        state: MockState = self.server.mock_state  # type: ignore[attr-defined]
        state.record(
            {
                "model": model_key(model),
                "tool_messages": tools_seen,
                "response": "tool:" + action["tool"] if action else "final",
                "stream": bool(request.get("stream")),
            }
        )

        if request.get("stream"):
            body = sse_body(completion_events(model, tools_seen))
            self._send(200, "text/event-stream", body)
        else:
            body = json.dumps(
                completion_json(model, tools_seen), separators=(",", ":")
            ).encode("utf-8")
            self._send(200, "application/json", body)


class MockServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True


def make_server(host: str, port: int, state_dir: Path | None) -> MockServer:
    server = MockServer((host, port), Handler)
    server.mock_state = MockState(state_dir)  # type: ignore[attr-defined]
    return server


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=18799)
    parser.add_argument("--state-dir", type=Path, default=None)
    args = parser.parse_args(argv)

    server = make_server(args.host, args.port, args.state_dir)
    host, port = server.server_address[:2]
    print(f"scyvera-sbx mock listening on http://{host}:{port}", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

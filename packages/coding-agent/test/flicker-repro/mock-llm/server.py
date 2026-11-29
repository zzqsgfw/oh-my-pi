#!/usr/bin/env python3
"""OpenAI-compatible mock for omp flicker reproduction.

- No real model / no outbound API.
- Streams random tokens slowly (workers stay "running").
- When tools include vibe_spawn and the turn looks like a director kickoff,
  returns parallel vibe_spawn tool_calls so omp parks/revives many workers.

Env:
  PORT          listen port (default 8787)
  WORKERS       vibe_spawn count on director kickoff (default 4)
  STREAM_MS     delay between SSE text chunks (default 80)
  STREAM_SECS   how long a worker turn streams before finishing (default 90)
  SEED          RNG seed (default 1)
"""

from __future__ import annotations

import json
import os
import random
import re
import threading
import time
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import urlparse

PORT = int(os.environ.get("PORT", "8787"))
WORKERS = max(1, int(os.environ.get("WORKERS", "4")))
STREAM_MS = max(5, int(os.environ.get("STREAM_MS", "80")))
STREAM_SECS = max(5, float(os.environ.get("STREAM_SECS", "90")))
RNG = random.Random(int(os.environ.get("SEED", "1")))

WORDS = (
	"alpha beta gamma delta epsilon zeta eta theta iota kappa "
	"接触 恢复 候选 穿透 冷启动 测速 并行 worker park revive focus "
	"S23 S21 T43 reacquire fallback pipeline smoke"
).split()

# sessionKey -> whether we already spawned for this conversation
_spawned: dict[str, bool] = {}
_lock = threading.Lock()


def _jid() -> str:
	return f"chatcmpl-{uuid.uuid4().hex[:12]}"


def _call_id() -> str:
	return f"call_{uuid.uuid4().hex[:10]}"


def _session_key(body: dict[str, Any]) -> str:
	# Prefer explicit header later; fall back to first user text hash-ish.
	msgs = body.get("messages") or []
	for m in msgs:
		if m.get("role") == "user":
			c = m.get("content")
			if isinstance(c, str):
				return c[:120]
			if isinstance(c, list):
				for part in c:
					if isinstance(part, dict) and part.get("type") == "text":
						return str(part.get("text", ""))[:120]
	return "default"


def _tool_names(body: dict[str, Any]) -> set[str]:
	names: set[str] = set()
	for t in body.get("tools") or []:
		fn = (t.get("function") or {}) if t.get("type") == "function" else t
		name = fn.get("name") or t.get("name")
		if name:
			names.add(name)
	return names


def _wants_spawn(body: dict[str, Any], key: str) -> bool:
	tools = _tool_names(body)
	if "vibe_spawn" not in tools:
		return False
	with _lock:
		if _spawned.get(key):
			return False
	# Kickoff: user asked to vibe / spawn / 并行, or first director turn.
	blob = json.dumps(body.get("messages") or [], ensure_ascii=False)
	if re.search(r"vibe_spawn|并行|spawn|flicker|闪烁|workers?", blob, re.I):
		return True
	# System vibe-mode + short user brief → still spawn once.
	return "vibe_spawn" in blob and blob.count('"role": "assistant"') + blob.count('"role":"assistant"') == 0


def _mark_spawned(key: str) -> None:
	with _lock:
		_spawned[key] = True


def _random_sentence() -> str:
	n = RNG.randint(4, 12)
	return " ".join(RNG.choice(WORDS) for _ in range(n)) + "。\n"


def _sse(data: dict[str, Any] | str) -> bytes:
	payload = data if isinstance(data, str) else json.dumps(data, ensure_ascii=False)
	return f"data: {payload}\n\n".encode()


def _chunk(cid: str, model: str, delta: dict[str, Any], finish: str | None = None) -> dict[str, Any]:
	return {
		"id": cid,
		"object": "chat.completion.chunk",
		"created": int(time.time()),
		"model": model,
		"choices": [{"index": 0, "delta": delta, "finish_reason": finish}],
	}


def _stream_text(handler: BaseHTTPRequestHandler, body: dict[str, Any]) -> None:
	cid = _jid()
	model = body.get("model") or "mock-flicker"
	handler.send_response(200)
	handler.send_header("Content-Type", "text/event-stream")
	handler.send_header("Cache-Control", "no-cache")
	handler.send_header("Connection", "keep-alive")
	handler.end_headers()
	handler.wfile.write(_sse(_chunk(cid, model, {"role": "assistant", "content": ""})))
	handler.wfile.flush()
	deadline = time.time() + STREAM_SECS
	while time.time() < deadline:
		piece = _random_sentence()
		# Emit character-ish chunks so the TUI paints often (stress focus attach).
		for i in range(0, len(piece), max(1, RNG.randint(1, 4))):
			handler.wfile.write(_sse(_chunk(cid, model, {"content": piece[i : i + 4]})))
			handler.wfile.flush()
			time.sleep(STREAM_MS / 1000.0)
		if RNG.random() < 0.08:
			time.sleep(RNG.uniform(0.3, 1.2))  # pause → park/revive pressure
	handler.wfile.write(_sse(_chunk(cid, model, {}, "stop")))
	handler.wfile.write(_sse("[DONE]"))
	handler.wfile.flush()


def _stream_spawns(handler: BaseHTTPRequestHandler, body: dict[str, Any]) -> None:
	cid = _jid()
	model = body.get("model") or "mock-flicker"
	handler.send_response(200)
	handler.send_header("Content-Type", "text/event-stream")
	handler.send_header("Cache-Control", "no-cache")
	handler.send_header("Connection", "keep-alive")
	handler.end_headers()
	handler.wfile.write(_sse(_chunk(cid, model, {"role": "assistant", "content": ""})))
	handler.wfile.flush()

	for i in range(WORKERS):
		call = _call_id()
		name = f"flicker-worker-{i + 1}"
		args = {
			"cli": "fast" if i % 2 == 0 else "good",
			"name": name,
			"prompt": (
				f"你是 worker {name}。持续输出调试日志风格的中英文混合文字，"
				f"不要调用工具，不要结束得太早。目标是让 TUI 长时间处于 running 状态。"
			),
		}
		# tool_calls streamed in OpenAI chunk form
		handler.wfile.write(
			_sse(
				_chunk(
					cid,
					model,
					{
						"tool_calls": [
							{
								"index": i,
								"id": call,
								"type": "function",
								"function": {"name": "vibe_spawn", "arguments": ""},
							}
						]
					},
				)
			)
		)
		arg_json = json.dumps(args, ensure_ascii=False)
		for j in range(0, len(arg_json), 24):
			handler.wfile.write(
				_sse(
					_chunk(
						cid,
						model,
						{"tool_calls": [{"index": i, "function": {"arguments": arg_json[j : j + 24]}}]},
					)
				)
			)
			handler.wfile.flush()
			time.sleep(0.01)

	handler.wfile.write(_sse(_chunk(cid, model, {}, "tool_calls")))
	handler.wfile.write(_sse("[DONE]"))
	handler.wfile.flush()


class Handler(BaseHTTPRequestHandler):
	protocol_version = "HTTP/1.1"

	def log_message(self, fmt: str, *args: Any) -> None:
		sys_stderr = __import__("sys").stderr
		print(f"[mock-llm] {self.address_string()} {fmt % args}", file=sys_stderr, flush=True)

	def _read_json(self) -> dict[str, Any]:
		n = int(self.headers.get("Content-Length") or 0)
		raw = self.rfile.read(n) if n else b"{}"
		try:
			return json.loads(raw.decode("utf-8"))
		except json.JSONDecodeError:
			return {}

	def do_GET(self) -> None:  # noqa: N802
		path = urlparse(self.path).path
		if path in ("/health", "/v1/health"):
			body = b'{"ok":true,"service":"mock-llm-flicker"}'
			self.send_response(200)
			self.send_header("Content-Type", "application/json")
			self.send_header("Content-Length", str(len(body)))
			self.end_headers()
			self.wfile.write(body)
			return
		if path in ("/v1/models", "/models"):
			payload = {
				"object": "list",
				"data": [{"id": "mock-flicker", "object": "model", "owned_by": "local"}],
			}
			body = json.dumps(payload).encode()
			self.send_response(200)
			self.send_header("Content-Type", "application/json")
			self.send_header("Content-Length", str(len(body)))
			self.end_headers()
			self.wfile.write(body)
			return
		self.send_error(404)

	def do_POST(self) -> None:  # noqa: N802
		path = urlparse(self.path).path
		if path not in ("/v1/chat/completions", "/chat/completions"):
			self.send_error(404)
			return
		body = self._read_json()
		key = _session_key(body)
		stream = bool(body.get("stream", True))
		if _wants_spawn(body, key):
			_mark_spawned(key)
			print(f"[mock-llm] director spawn x{WORKERS} key={key!r}", flush=True)
			if stream:
				_stream_spawns(self, body)
			else:
				self._json_spawns(body)
			return
		print(f"[mock-llm] stream text ~{STREAM_SECS}s key={key!r}", flush=True)
		if stream:
			_stream_text(self, body)
		else:
			self._json_text(body)

	def _json_text(self, body: dict[str, Any]) -> None:
		payload = {
			"id": _jid(),
			"object": "chat.completion",
			"created": int(time.time()),
			"model": body.get("model") or "mock-flicker",
			"choices": [
				{
					"index": 0,
					"message": {"role": "assistant", "content": _random_sentence() * 3},
					"finish_reason": "stop",
				}
			],
			"usage": {"prompt_tokens": 1, "completion_tokens": 1, "total_tokens": 2},
		}
		raw = json.dumps(payload, ensure_ascii=False).encode()
		self.send_response(200)
		self.send_header("Content-Type", "application/json")
		self.send_header("Content-Length", str(len(raw)))
		self.end_headers()
		self.wfile.write(raw)

	def _json_spawns(self, body: dict[str, Any]) -> None:
		calls = []
		for i in range(WORKERS):
			calls.append(
				{
					"id": _call_id(),
					"type": "function",
					"function": {
						"name": "vibe_spawn",
						"arguments": json.dumps(
							{
								"cli": "fast" if i % 2 == 0 else "good",
								"name": f"flicker-worker-{i + 1}",
								"prompt": f"worker {i + 1}: stream logs, no tools, stay running.",
							},
							ensure_ascii=False,
						),
					},
				}
			)
		payload = {
			"id": _jid(),
			"object": "chat.completion",
			"created": int(time.time()),
			"model": body.get("model") or "mock-flicker",
			"choices": [
				{
					"index": 0,
					"message": {"role": "assistant", "content": None, "tool_calls": calls},
					"finish_reason": "tool_calls",
				}
			],
			"usage": {"prompt_tokens": 1, "completion_tokens": 1, "total_tokens": 2},
		}
		raw = json.dumps(payload, ensure_ascii=False).encode()
		self.send_response(200)
		self.send_header("Content-Type", "application/json")
		self.send_header("Content-Length", str(len(raw)))
		self.end_headers()
		self.wfile.write(raw)


def main() -> None:
	server = ThreadingHTTPServer(("0.0.0.0", PORT), Handler)
	print(f"[mock-llm] listening on :{PORT} workers={WORKERS} stream_secs={STREAM_SECS}", flush=True)
	server.serve_forever()


if __name__ == "__main__":
	main()

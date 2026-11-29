#!/bin/bash
set -euo pipefail
BASE="${1:-http://127.0.0.1:8787}"
curl -fsS "$BASE/health"
echo
curl -fsS "$BASE/v1/models" | head -c 200
echo
echo "--- stream sample ---"
curl -fsS -N "$BASE/v1/chat/completions" \
	-H 'content-type: application/json' \
	-d '{"model":"mock-flicker","stream":true,"messages":[{"role":"user","content":"hi stream"}]}' \
	| head -n 8

#!/bin/bash
# Host-side: mock in docker (or local python), omp on the host TUI (best for watching flicker).
set -euo pipefail
ROOT="$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd -P)"
REPO="$(CDPATH= cd -- "$ROOT/../../../.." && pwd -P)"
export PATH="${HOME}/.bun/bin:${PATH}"

cd "$ROOT"
docker compose up -d mock-llm

# Wait healthy
for i in $(seq 1 30); do
	if curl -fsS http://127.0.0.1:8787/health >/dev/null 2>&1; then
		break
	fi
	sleep 0.3
done
curl -fsS http://127.0.0.1:8787/health
echo

AGENT_DIR="${TMPDIR:-/tmp}/omp-flicker-agent"
mkdir -p "$AGENT_DIR/sessions"
cp -f "$ROOT/omp-config/config.yml" "$AGENT_DIR/config.yml"
cp -f "$ROOT/omp-config/models.host.yml" "$AGENT_DIR/models.yml"

# Isolated agent dir so we do not touch the real ~/.omp/agent ChatGPT accounts.
export PI_CODING_AGENT_DIR="$AGENT_DIR"

mkdir -p "$ROOT/workspace"
cd "$ROOT/workspace"

echo "PI_CODING_AGENT_DIR=$PI_CODING_AGENT_DIR"
echo "In omp: /vibe → 输入「spawn 4 workers 测闪烁」；点进某个 worker 再切回，看是否 main⇄worker 狂闪。"
exec "$REPO/packages/coding-agent/scripts/omp" --model mock/mock-flicker "$@"

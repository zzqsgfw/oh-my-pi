#!/bin/bash
# Bring up omp against mock-llm inside the compose network.
set -euo pipefail

export HOME="${HOME:-/home/omp}"
AGENT_DIR="${PI_CODING_AGENT_DIR:-$HOME/.omp/agent}"
export PI_CODING_AGENT_DIR="$AGENT_DIR"
mkdir -p "$AGENT_DIR/sessions" "$AGENT_DIR/skills" /workspace
# Seed harness config into the writable agent volume (named volume would hide bind mounts).
if [[ -d /config ]]; then
	cp -f /config/config.yml "$AGENT_DIR/config.yml"
	cp -f /config/models.yml "$AGENT_DIR/models.yml"
fi
if [[ ! -x /host-bun/bin/bun ]]; then
	echo "omp-entrypoint: host bun missing at /host-bun/bin/bun" >&2
	exit 1
fi

# Natives live under the host cache; loader also checks ~/.bun/bin — symlink there.
node_file=$(find "${HOME}/.omp/natives" -name 'pi_natives.linux-x64-modern.node' 2>/dev/null | head -1 || true)
if [[ -n "$node_file" ]]; then
	mkdir -p /host-bun/bin 2>/dev/null || true
	# /host-bun is read-only; put a copy path bun/omp can see via HOME.
	mkdir -p "$HOME/.bun/bin"
	ln -sfn "$node_file" "$HOME/.bun/bin/pi_natives.linux-x64-modern.node"
fi

OMP_BIN=/omp/packages/coding-agent/scripts/omp
if [[ ! -x "$OMP_BIN" ]]; then
	echo "omp-entrypoint: missing $OMP_BIN" >&2
	exit 1
fi

cd /workspace
/host-bun/bin/bun -e 'const r=await fetch("http://mock-llm:8787/health"); console.log("mock health:", await r.text())' || echo "mock health: FAIL"
echo "Starting omp (model mock/mock-flicker). Try: /vibe then ask to spawn 4 workers for flicker test."
echo

exec "$OMP_BIN" --model mock/mock-flicker "$@"

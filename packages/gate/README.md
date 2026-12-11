# @oh-my-pi/omp-gate

Local egress gate for OMP: a loopback CONNECT proxy that forwards provider
traffic only from an approved egress IP, plus the `/ip-gate` tuning workflow.
Design: `docs/custom/omp-gate.md`.

`src/shared/*` holds the stable model and service contracts; `src/host/*`
(config store, bench, launcher, `omp gate` CLI) and `src/container/*` (CONNECT
server, DNS-bound checks) are implemented on top of them.

## Modes

| Mode      | Checks run | Refuses | Config writable              |
| --------- | ---------- | ------- | ---------------------------- |
| `on`      | yes        | yes     | no                           |
| `dry-run` | yes        | no      | only via tuning apply        |
| `off`     | no         | no      | no                           |

The mode lives in gate state; `config.gate.defaultMode` only seeds a fresh
start. `on` requires user confirmation and a valid, signed config. There is no
`lock` command: config is the source of truth.

## Layout

```text
src/shared/types.ts        config schema, snapshots, verdicts, state, watcher/
                           purity/tunnel contracts
src/shared/interfaces.ts   GateServer, ConfigStore, HostClient, BenchRunner,
                           DockerRunner, resolver/connector/probe injection
src/shared/paths.ts        ~/.config/omp/gate + ~/.local/state/omp/gate
src/host/                  config store, admin client, bench, launcher, /ip-gate
src/container/             CONNECT server, on/dry-run/off machine, tunnels, DNS
docker/Dockerfile.min      minimal bundled gate image
skills/ip-gate-tuning/     skill prompt used by /ip-gate update
```

Host and container modules are subpath imports (`@oh-my-pi/omp-gate/host/*`,
`@oh-my-pi/omp-gate/container/*`); the package root exports only the pure
shared contracts.

## Config

`~/.config/omp/gate/config.json` (override with `OMP_GATE_CONFIG`). Drafts,
state, logs, and backups live under `~/.local/state/omp/gate`
(`OMP_GATE_STATE_DIR`). `createDefaultGateConfig()` returns the design default;
`guardrails` (egress allow-list, hard purity limits, restricted countries,
gated providers) are immutable during tuning, and everything under
`tuning.allowedPaths` is a tunable benchmark parameter.

## Commands

```text
/ip-gate status   read /state, no model call
/ip-gate update   ensure dry-run, send the ip-gate-tuning skill prompt
/ip-gate dry-run  check and record, never refuse
/ip-gate off      pure forwarding
/ip-gate on       check and refuse; requires user confirmation
```

Host CLI:

```text
omp gate bench --json                        # full check from the live gate
omp gate bench --config <draft> --shadow     # isolated shadow gate on the draft
omp gate config init                         # write default config when missing
omp gate config apply --draft <path> --session-token <token>
                                             # dry-run only; validates guardrails +
                                             # tunables, then reloads the live gate
```

## Development

```sh
bun test
bun run check:types
bun run check
```

The container bundle must be self-contained: `container/*` imports only
Bun/Node built-ins and relative modules, never host packages or files. Build
the image from the repository root:

```sh
docker build -f packages/gate/docker/Dockerfile.min -t omp-gate:dev .
```

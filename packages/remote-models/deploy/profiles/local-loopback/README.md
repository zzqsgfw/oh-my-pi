> **Legacy / dev fixture (v7).** Routes are pi-native only
> (`/v1/pi/models`, `/v1/pi/stream`); OpenAI `/v1` routes were removed.

# local-loopback profile

Development-only example: `server.listen` is `127.0.0.1:<port>` and
`auth.mode: none`, so anything on the local machine can call it without a
token. Use it to benchmark a local engine or to exercise the server against a
fake upstream; never deploy it on a shared or public address.

## Files

```text
config.example.yaml   loopback listener, no TLS/auth, local `serve` upstream,
                      commented `forward` upstream for fake-gateway tests
```

## When to use

- Benchmarking a local vLLM / llama.cpp / LiteLLM process (OpenAI-compatible
  `serve` upstream with `models.source: discover`).
- Integration testing when no real forward gateway or provider credentials
  exist: run a fake upstream and point the commented `local-forward` block at
  it.
- Reaching a remote deployment through an SSH tunnel (`ssh -L
  <local-port>:localhost:<port> <server>`), where the remote side runs a
  loopback listener.

Do not use it as a model for production: loopback listeners skip TLS and
bearer auth by design, and `auth.mode: none` rejects any configured clients.
This profile never uses mTLS; the public mTLS + bearer surface is
`uk-forward`.

## Fake upstream walkthrough

1. Start a minimal pi-native fake (any Bun/Node/Python HTTP server) that
   answers `GET /v1/pi/models` and `POST /v1/pi/stream` on
   `127.0.0.1:<fake-port>`.
2. Copy `config.example.yaml`, uncomment the `local-forward` upstream, set the
   fake port, and keep it on loopback.
3. Point a client at `http://127.0.0.1:<listen-port>/v1` with model
   `forward/<wire-model-id>` (or `local/<engine-model>` for the serve upstream).
4. Verify `/v1/pi/models`, a streaming pi-native turn, and that the process only
   listens on loopback (`ss -lntp`).

No provider credentials are involved; the fake upstream can echo request
fields so request rewriting (`/v1` joining, prefix stripping) is visible.

## Test commands

From `packages/remote-models`:

```bash
bun test
bun run check:types
```

Parse the shipped example directly (validates the YAML against the schema):

```bash
bun -e 'import { readFileSync } from "node:fs"; import { parseConfig } from "./src/shared/config.ts"; parseConfig(readFileSync("deploy/profiles/local-loopback/config.example.yaml", "utf8")); console.log("ok")'
```

The other two profiles contain `<placeholders>`, so they are templates to copy
and fill, not files to parse as-is.

## Config selection

`--config <path>` wins; `OMP_REMOTE_CONFIG` is the fallback. For local runs
point `--config` at this example (or a copy) directly; no secrets are needed.

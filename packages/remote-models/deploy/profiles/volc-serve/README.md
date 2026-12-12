> **Design space (v7).** `serve` is retained for future vLLM work but the
> northbound OpenAI face is removed; northbound is pi-native only.

# volc-serve profile

Sanitized template for a `serve` deployment on Volcengine: one pi-native
northbound face in front of an existing OpenAI-compatible inference endpoint
(vLLM / LiteLLM / llama.cpp).
Unlike `uk-forward`, this profile does not forward provider credentials; it
proxies to model servers whose own tokens are named by env var.

This profile is **loopback / private-network only**. It has no public listener
and no public mTLS configuration. Public exposure with mutual TLS is
`uk-forward`; do not convert this template into a public `0.0.0.0:443` bearer
listener.

## Files

```text
config.example.yaml   loopback listener (auth.mode none), serve upstream,
                      static models, /health/liveliness, 262144 and 1000000
                      context examples
```

## Deploy

1. Stand up the inference endpoint first (vLLM, LiteLLM, or similar) and note
   its private base URL. The `serve` upstream speaks OpenAI to the engine
   (`/v1/models`, `/v1/chat/completions`); northbound is pi-native only.
2. Copy `config.example.yaml` to `/etc/omp-relay/config.yaml` (mode `600`) and
   fill every `<placeholder>`, including model ids, prefixes, the listen port,
   and the upstream token env name.
3. Reach the gateway through an SSH tunnel or a private overlay:

   ```bash
   ssh -L <local-port>:localhost:<listen-port> <server>
   ```

   Loopback listeners skip TLS and bearer auth by design; that is only
   acceptable when the only path in is the tunnel. Never bind this profile to
   a public address, and never expose the engine port itself.
4. Set `OMP_SERVE_UPSTREAM_TOKEN` (server to engine) in the service env file,
   mode `600`. There is no client token for this profile.
5. Health: the server polls `health.path` per upstream. `/health/liveliness`
   matches common vLLM/SGLang deployments; switch to `/health` or `/healthz`
   if the engine exposes a different path.

If several hosts need access, use a private overlay or per-host tunnels. Do
not add a public reverse proxy in front of this profile; a public gateway must
use the mTLS + bearer `uk-forward` profile instead.

## Static models and context

The catalog is `source: static`, so the pi-native model list is exactly what the config
lists; no discovery call is made. Exposed ids are `<model-prefix>/<id>`. The
examples show a 256K-context model (`contextWindow: 262144`,
`maxTokens: 32768`) and a 1M-context model (`contextWindow: 1000000`,
`maxTokens: 262144`); adjust to the real engine limits. `maxTokens` is the
maximum output tokens, not the context size.

## Egress

`serve` defaults to `policy: monitor` and `failClosed: false`: the egress
probe only observes, and requests are not gated on account risk. Set
`policy: enforce` only if this endpoint must be pinned to a fixed egress.
`allowed` accepts exact IPs, CIDRs, or `AS<number>`.

## Design space, not implemented

- `lifecycle` (`ssh` / `volc`) is reserved for future endpoint lifecycle
  management (start/stop of the remote engine). V1 only accepts
  `type: none`; any other value is a config error (`reserved but not
  implemented in v1`). No cloud resource orchestration is performed.
- `ingress.anthropicMessages` (Anthropic `/v1/messages` passthrough) is
  likewise reserved and rejected in v1. Upstream (`serve`) is OpenAI-compatible; northbound is
  pi-native only.
- See `docs/custom/uk-relay.md` (v2 and the v3 security chapter) and the
  package README for the full contract.

## Notes

- Real hostnames, IPs, certificates, and tokens stay outside git: server
  config under `/etc/omp-relay`, client config under `~/.omp`.
- Config selection: `--config <path>` wins; `OMP_REMOTE_CONFIG` is the
  fallback.
- Tool bridge stays disabled (`tools.enabled: false`) and is not used by this
  profile.

# remote-models (client extension)

OMP client half of the remote-models gateway. One external JSON config, named
by `OMP_REMOTE_CONFIG`, drives:

- a provider registration (`openai-completions`) pointing at the gateway;
- optional `GET /v1/models` discovery with omp metadata fallbacks;
- an optional loopback reverse proxy for gateways behind a private CA
  and/or requiring a client certificate (mTLS);
- an optional outbound tool bridge (disabled by default).

Configuration, tokens and certificates live outside the repository; this
directory contains no endpoint, token, key, cert or absolute client path.

## Config

The file is external (keep it mode `600`); its path comes only from the
environment:

```json
{
	"provider": "remote-models",
	"baseUrl": "https://<gateway-host>/v1",
	"tokenEnv": "OMP_REMOTE_TOKEN",
	"api": "openai-completions",
	"discovery": true,
	"tls": {
		"caFile": "<absolute-path-to-ca.pem>",
		"certFile": "<absolute-path-to-client-cert.pem>",
		"keyFile": "<absolute-path-to-client-key.pem>"
	},
	"models": [{ "id": "<optional-static-fallback-id>" }],
	"bridge": {
		"enabled": false,
		"url": "wss://<gateway-host>/v1/tools/bridge",
		"tokenEnv": "OMP_REMOTE_TOOLS_CLIENT_TOKEN",
		"tls": {
			"caFile": "<absolute-path-to-ca.pem>",
			"certFile": "<absolute-path-to-client-cert.pem>",
			"keyFile": "<absolute-path-to-client-key.pem>"
		},
		"allowlist": ["<command>"],
		"cwdRoot": "<absolute-working-root>",
		"safePath": "<colon-separated-search-path>"
	}
}
```

- `baseUrl` is appended with `/chat/completions` by OMP, so include `/v1`
  when the gateway is rooted there. Discovery tolerates a missing `/v1` and
  never duplicates one. It must be `https` unless the host is loopback and no
  `tls` file is set. Configuring any `tls.caFile`/`certFile`/`keyFile` forces
  `https` on every host, and the loopback proxy refuses a plain-http remote
  URL instead of starting.
- `tokenEnv` is an environment-variable _name_; the token itself is resolved
  by OMP and sent as a bearer header.
- `discovery: true` installs `fetchDynamicModels`, which reads the OpenAI
  model list plus optional per-entry metadata (`contextWindow`, `maxTokens`,
  `reasoning`, `input`, `cost`, directly or under `omp`). Missing metadata
  uses conservative defaults (128K context, 32K output, text input, zero
  cost). Errors fall back to the last cached roster, then an empty list.
- `models` is optional; static rows remain as fallbacks next to live
  discovery.
- `tls.caFile` verifies the gateway certificate; `tls.certFile` +
  `tls.keyFile` present this device's client certificate for a
  `mtls+bearer` gateway. `certFile` and `keyFile` must be set together. Any
  TLS field starts a process-wide reverse proxy on `127.0.0.1:<ephemeral
  port>` that dials the gateway with the configured CA and client identity
  and streams responses back. The provider points at the local proxy. Without
  TLS fields the provider uses the remote base URL directly. With any TLS
  field set, both the OpenAI and Gemini base URLs must be `https`; plain
  `http` to a non-loopback host is rejected even when no TLS files are
  configured.
- For a public gateway, all three files live under `~/.omp` (directory `700`,
  files `600`), never in git. Client certificates are per-device and rotate
  every 90 days; replace the files and reconnect. The bearer token stays in
  the environment named by `tokenEnv`. mTLS is the admission layer; the token
  identifies the client for limits/model allow-lists and can be revoked on
  its own. The certificate CN is **not** bound to a bearer client id and is
  not used for identity; add a CRL or CN-to-client binding later if hard
  certificate revocation is required.

## Bridge

The tool bridge is the local command-execution channel. It dials
`wss://<gateway>/v1/tools/bridge`; the edge terminates mTLS on the same `443`
listener as the model API and proxies to a loopback-only tool broker. It is
off by default. With `bridge.enabled: true`, `session_start` connects and
`session_shutdown` disconnects; one process shares a single bridge per `url` +
`bridgeId` with reference counting, so subagent sessions never open a second
connection to the broker (which allows one active bridge).

- **mTLS**: `bridge.tls.caFile/certFile/keyFile` are the device CA and client
  certificate pair (absolute paths; `certFile` and `keyFile` must be set
  together). When `bridge.tls` is omitted the top-level
  `tls.caFile/certFile/keyFile` are inherited, so one device identity serves
  both the model API and the tools route. Any configured TLS file requires
  `wss`.
- **Token**: `bridge.tokenEnv` names the device's edge **tools** token. It is
  a separate namespace from the model `tokenEnv`: a model token cannot open
  the tools route, and the tools token cannot call `/v1/*` or `/v1beta/*`.
  The tools token is only sent on this WebSocket and is never written into a
  model request.
- **Local policy**: allowlist, cwd root, timeouts, output cap, env filter and
  max concurrent jobs are enforced on this device, not by the edge. The
  audit log stays local.
- `bridge.allowInsecureWs` (plain `ws`) is a loopback-only development escape
  hatch; `bridge.tls.rejectUnauthorized: false` is also development-only.
  Leave both off for real deployments. The bridge is independent of the model
  path and uses its own token.

## Commands

```
/remote-models                                  status (healthz, models, CA/proxy, bridge)
/remote-models discovery                        forced /v1/models probe
/remote-models bridge                           bridge status
/remote-models bridge connect|disconnect        start/stop the shared bridge now
/remote-models bridge config                    local bridge policy summary
```

`OMP_REMOTE_STATUS=1` prints the same status report at extension load
(stderr + OMP log), which is how headless `omp -p` runs can be checked.

## Security

- The gateway is a standard OpenAI-compatible surface (or, for a
  `wire: gemini` upstream, its native `/v1beta` routes) secured by mTLS +
  bearer; there is no custom wire obfuscation or hidden route scheme.
- On the server, upstream `auth.type: bearer`/`inject` credentials are
  rejected when the upstream is a cleartext non-loopback `http` URL (the
  same rule applies to `wire: gemini`). Loopback `http` is accepted for
  tunnels/local engines; credential-free upstreams may still use `http`.
- The gateway `/healthz` is public minimal metadata (upstream ids/types,
  readiness, model counts) with no URL, token or error detail. It is not
  authenticated; do not treat it as a private endpoint.
- No endpoint, token, key, CA or absolute client path is compiled in.
- Token values are never printed or logged; status reports only
  "set (value redacted)".
- The CA proxy listens on loopback only, pins the request origin to the
  configured gateway, does not follow redirects and never injects credentials.
- The bridge is off by default and only dials out; it runs structured argv
  under the local policy and keeps its audit file local.
- The client never sends certificates or tokens as request content; only the
  loopback proxy holds the TLS identity.

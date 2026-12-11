# uk-forward profile

Sanitized template for the UK `forward` deployment: one public HTTPS listener
on `443` with **mutual TLS + per-device bearer** in front of a
credential-forwarding gateway (auth-gateway). Provider OAuth tokens never
leave the server; clients hold only their own client certificate/key and a
bearer token.

This is a standard OpenAI-compatible gateway: `/v1/models` and
`/v1/chat/completions` only. Security comes from mTLS, bearer tokens, route and
model allow-lists, and per-client rate limits — not from a custom protocol or
from hiding routes. The Gemini variant (`config.gemini.example.yaml`) exposes
the native `/v1beta` Gemini passthrough instead; it does not translate to
OpenAI.

## Files

```text
config.example.yaml               server config: 443 + mTLS + bearer, forward upstream, egress enforce
config.gemini.example.yaml        same listener, Gemini wire forward (wire: gemini)
env.example                       token/env names with empty values (server + optional tools)
tools.example.json                optional loopback tool-broker config, disabled by default
tools.env.example                 broker bridge/exec token env names with empty values
systemd/omp-remote.service        hardened server unit (public HTTPS, mTLS)
systemd/omp-remote-tools.service  optional tool-broker unit, hardened, disabled by default
fail2ban/filter.d/omp-remote.conf JSON-metadata failregex
fail2ban/jail.d/omp-remote.local  jail template
```

## Security model

- Non-loopback listeners must be `443` with server TLS. `config.example.yaml`
  and the Gemini profile set `server.tls.certPath`, `keyPath`,
  `clientCaPath` and `requireClientCert: true`. A connection without a valid
  client certificate fails at the TLS handshake.
- `server.auth.mode: mtls+bearer` requires both factors: the verified client
  certificate **and** the bearer token for that client. Bearer alone is never
  accepted on the public listener. mTLS is the admission layer; the token
  identifies the client for `allowModels`, rate limits and revocation. The
  certificate CN is not bound to `clients[].id` and is not used for identity.
- `GET /healthz` is public and intentionally minimal: it reports upstream
  ids/types, readiness and model counts (no URLs, tokens, or error strings).
  It is **not** authenticated; treat it as minimal metadata. A stricter
  deployment would need a separate authenticated health surface.
- The server routes only a fixed allow-list: `/v1/models`,
  `/v1/chat/completions`, and — for a Gemini wire upstream — the four native
  Gemini routes. Every other path, method, or query answers `404` / `400`;
  there is no arbitrary upstream path passthrough.
- `server.auth.clients[].allowModels` restricts each device to its models.
  `server.limits` applies per-client request rate and stream concurrency caps.
- `tools.enabled` stays `false` unless the optional tool bridge is
  provisioned. When enabled it adds exactly one WebSocket route
  (`tools.path`, default `/v1/tools/bridge`) to this **same 443/mTLS
  listener**. The edge authenticates the device with a tools token (a
  namespace separate from model tokens), then proxies frames to the
  loopback-only tool broker, injecting its own broker bridge token. Device
  certificates and tokens are never forwarded to the broker. The broker's
  `/v1/tools/exec` and `/v1/tools/cancel` stay loopback-only; they are never
  exposed on 443. Client-side `bridge.allowInsecureWs` and
  `bridge.tls.rejectUnauthorized: false` are development-only and must stay
  off here.
- The relay is not a zero-knowledge service: TLS terminates here, so request
  and response plaintext is visible in process memory. That is an inherent
  boundary of any third-party API relay. The server guarantees metadata-only
  logs, no body/header persistence, and no session database — not
  zero-visibility.

## Deploy

1. Copy `config.example.yaml` (or `config.gemini.example.yaml`) to
   `/etc/omp-remote/config.yaml` and fill every `<placeholder>`. Copy
   `env.example` to `/etc/omp-remote/remote.env` (mode `600`) and fill the
   token values.
2. Put only the server certificate/key and the **public** client CA bundle
   under `/etc/omp-remote/tls/` (root-readable; key mode `600`). Never copy
   the CA private key to the server.
3. Install both units from `systemd/` into `/etc/systemd/system/`, fill
   `<omp-user>`, `<service-home>`, and the binary paths, then
   `systemctl daemon-reload && systemctl enable --now omp-remote`.
   The `omp-remote-tools` unit stays disabled unless the tool bridge is
   provisioned (step 6).
4. Keep the underlying auth-gateway on loopback. If it runs on the same host,
   use `baseUrl: "http://localhost:<gateway-port>/v1"`; if remote, the public
   listener still exposes only this server, not the gateway. A remote
   upstream with `auth.type: bearer` or `inject` must be `https`; `http` is
   only accepted for a loopback upstream host.
5. Provision each device with its own client certificate/key and bearer
   token. The token maps to a `clients[].id` via `tokenEnv`. The certificate
   CN is not checked against that id; mTLS only proves the peer holds a
   CA-signed certificate.

## Tool bridge (optional, disabled by default)

The reverse tool bridge reuses the public `443` mTLS listener; it does not add
a second public port and the broker never leaves loopback.

```text
device OMP bridge
  └─ wss://<gateway>/v1/tools/bridge   client certificate + edge tools token
       └─ omp-remote (edge, 443/mTLS)  authenticates device; opens one loopback WS
            └─ ws://127.0.0.1:<broker-port>/v1/tools/bridge
                 Authorization: Bearer <broker bridge token>
                 └─ omp-remote-tools (loopback only)
                      POST /v1/tools/exec  (exec token, localhost callers only)
```

- Enable it in `config.yaml` with `tools.enabled: true` plus `path`,
  `upstreamUrl`, `clients` (one edge `tokenEnv` per device) and
  `upstreamTokenEnv` (the broker bridge token). All four are required; the
  edge refuses to start if any of those env vars is missing or shorter than
  16 characters.
- `tools.upstreamUrl` must stay loopback (`ws://127.0.0.1:<port>/...`; `wss`
  is accepted only for a loopback host). The edge resolves the hostname at
  startup and refuses a name that resolves off loopback.
- Tokens are separate namespaces: a model bearer token cannot open
  `/v1/tools/bridge` (401), and a tools token cannot call `/v1/models`,
  `/v1/chat/completions` or `/v1beta/*` (401). The edge rejects a config that
  reuses the same `tokenEnv` name for both, and refuses to start if the
  resolved token values collide.
- Exactly one device bridge may be active; another upgrade gets `409`
  without waiting. Frames sent before the broker socket opens are buffered up
  to 512 KiB; past that the device is closed with `1009`. Broker/upstream
  failures close the device with `1011`.
- Only this one route is proxied. `/v1/tools/exec` and `/v1/tools/cancel`
  remain loopback-only broker APIs; the edge never exposes them.
- Deploy the broker with `tools.example.json` (copy to
  `/etc/omp-remote/tools.json`, mode 600) and `tools.env.example` (copy to
  `/etc/omp-remote/tools.env`, mode 600). The bridge value must match
  `OMP_REMOTE_TOOLS_BRIDGE_TOKEN` in `remote.env`; keep an explicit
  `execTokenEnv` so local callers use a different token. If `execTokenEnv` is
  omitted, the broker falls back to the bridge token (legacy behaviour; an
  explicit exec token is preferred).
- Run the broker unit only on loopback:
  `systemctl enable --now omp-remote-tools`. Its `/healthz` reports bridge
  liveness without a token; keep it local.

Client device config (external, mode 600):

```json
{
  "bridge": {
    "enabled": false,
    "url": "wss://<gateway-host>/v1/tools/bridge",
    "tokenEnv": "OMP_REMOTE_TOOLS_CLIENT_TOKEN_A",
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

- This is the local command-execution channel; keep `enabled: false` until a
  person explicitly connects (`/remote-models bridge connect`). The local
  allowlist, cwd root, timeouts, output cap and concurrency limits are
  enforced by the device, not the edge.
- The bridge inherits the top-level `tls.caFile/certFile/keyFile` when
  `bridge.tls` is omitted, so the same device certificate serves the model
  API and the tools route. Any TLS file forces `wss`; plain `ws` is allowed
  only for a loopback host with `allowInsecureWs: true` (development only).
- `tokenEnv` here is the **edge tools token**, never the model token, and it
  is only sent on this WebSocket. It must not be put in a model request.

## Certificates

Hierarchy and placement:

- One CA, generated and kept **offline**. The CA private key never touches the
  server, the client, the network or git.
- Server: server certificate + server private key + the public client CA
  bundle. The server has no CA private key.
- Each device: an independent client certificate and private key, valid for
  **90 days**. Rotate before expiry (re-sign with the same CA); the server
  picks up new connections without a restart.
- Client certificates and keys live only on the client, under `~/.omp`
  (directory `700`, files `600`). They never enter git, model config, logs, or
  chat.
- The CN is not bound to a bearer `clients[].id`; changing a device name does
  not require reissuing its certificate. This admission-only model is
  deliberate: tokens carry identity/limits/revocation, and certificates are
  short-lived. Hard certificate revocation would need a CRL (or CN binding)
  that this profile does not enable yet.
- Revocation: removing a client from `server.auth.clients` and restarting
  revokes its bearer immediately. Certificate-level revocation is bounded by
  the 90-day lifetime; rotate the client CA bundle (this reissues every
  device) or use a CRL if enabled for hard revocation. fail2ban is not a
  revocation mechanism.

Generate with placeholders only (run CA commands on the offline machine; run
server/client CSRs where the keys will live):

```bash
# Offline CA (once)
openssl genpkey -algorithm ED25519 -out ca.key
openssl req -x509 -new -key ca.key -days 3650 -subj "/CN=<ca-common-name>" -out ca.crt

# Server certificate
openssl genpkey -algorithm ED25519 -out server.key
openssl req -new -key server.key -subj "/CN=<server-name>" -out server.csr
openssl x509 -req -in server.csr -CA ca.crt -CAkey ca.key -CAcreateserial \
  -days 365 -sha256 -out server.crt \
  -extfile <(printf "subjectAltName=DNS:<server-hostname>")

# One client certificate per device (90 days)
openssl genpkey -algorithm ED25519 -out client.key
openssl req -new -key client.key -subj "/CN=<device-id>" -out client.csr
openssl x509 -req -in client.csr -CA ca.crt -CAkey ca.key -CAcreateserial \
  -days 90 -sha256 -out client.crt
```

Real hostnames, device ids, serials, and paths stay in the deployment, not in
this repository. Verify a certificate before distribution with
`openssl verify -CAfile ca.crt server.crt` / `client.crt`.

## Client side

The client extension config lives at `~/.omp` (mode `600`) and points at the
public gateway. For this profile it needs all three TLS files plus the bearer
env name:

```json
{
  "baseUrl": "https://<gateway-host>/v1",
  "tokenEnv": "OMP_REMOTE_CLIENT_TOKEN_A",
  "tls": {
    "caFile": "<absolute-path-to-ca.pem>",
    "certFile": "<absolute-path-to-client-cert.pem>",
    "keyFile": "<absolute-path-to-client-key.pem>"
  }
}
```

The local CA proxy presents the client certificate when dialing the gateway.
Keep these files under `~/.omp`; do not embed PEM contents in the JSON. The
client requires `https` for any non-loopback `baseUrl`, and any configured
TLS file forces `https` even for a loopback host. Plain `http` is accepted
only for a loopback host with no TLS files (development/SSH tunnel).

## Service hardening and logging

Both systemd units apply the same secret-hygiene settings:

| Setting | Effect |
|---|---|
| `LimitCORE=0` | no core dumps containing request plaintext or tokens |
| `MemorySwapMax=0` | no swap-out of process memory |
| `PrivateTmp=true` | private temporary directory |
| `NoNewPrivileges=true` | no privilege escalation |
| `ProtectSystem=strict` | filesystem read-only except API VFS |
| `UMask=0077` | owner-only files by default |
| `ProtectHome=read-only`, `PrivateDevices=true`, empty capability sets | reduced service surface |
| `UnsetEnvironment=PI_REQ_DEBUG` | disables request debug dumps |

The service logs one JSON metadata line per event and cannot log bodies,
headers, or tokens (see `src/server/log.ts`). Do not enable request debug and
do not add a reverse proxy that logs bodies.

## Gemini forward

`config.gemini.example.yaml` is the Gemini variant of this profile:

- `type: forward` + `wire: gemini`: native Gemini passthrough. There is no
  OpenAI translation, and the Gemini upstream never appears in the OpenAI
  `/v1/models` catalog or `/v1/chat/completions`.
- Edge auth: mTLS + the device's bearer token. Native Gemini SDKs may send
  the same edge token as `x-goog-api-key`; the gateway consumes it and never
  forwards it. The real Gemini key stays server-side.
- Credential: `auth.type: inject`, `header: x-goog-api-key`, value read from
  the server env (`GEMINI_API_KEY`). Clients never see the Gemini key.
- Route allow-list: `GET /v1beta/models`, `GET /v1beta/models/<model>`,
  `POST /v1beta/models/<model>:generateContent`,
  `POST /v1beta/models/<model>:streamGenerateContent`. Query allow-list: only
  `alt=sse`. Other paths, methods, and queries are refused.
- Model metadata is `source: static`, keyed by native Gemini id (no prefix);
  `allowModels` uses the same native ids. No discovery of other providers.
- Egress defaults to `policy: monitor`; use `enforce` + `failClosed: true`
  only when the egress address must be pinned.
- This server does not install agy (antigravity-cli) and creates no session
  database. Calls are stateless forwards; history is client-side only under
  `~/.omp`.

## fail2ban

The filter matches only JSON metadata fields: `auth.rejected` (401) and
`request.rejected` + `rate_limited` (429), capturing the socket peer address
from `remote`. Tokens, headers, and bodies are never logged, so they can never
be matched or banned on.

```json
{"ts":"<iso>","event":"auth.rejected","status":401,"durationMs":<ms>,"reason":"<missing_token|invalid_token>","remote":"<client-ip>"}
{"ts":"<iso>","event":"request.rejected","client":"<client-id>","status":429,"durationMs":<ms>,"reason":"rate_limited","remote":"<client-ip>"}
```

Install filter and jail under `/etc/fail2ban/`, fill `<admin-ip-or-cidr>`,
verify with `fail2ban-regex '<sample line>' /etc/fail2ban/filter.d/omp-remote.conf`,
then `fail2ban-client reload`. mTLS handshake failures happen before HTTP and
may not produce a JSON event: mTLS, bearer rotation, and model allow-lists are
the primary controls; fail2ban only handles post-handshake auth and rate-limit
abuse.

## Ports and management

- Public model traffic: `443` with mTLS. Plain HTTP and certificate-less
  handshakes are rejected. The optional tool bridge shares this listener at
  `/v1/tools/bridge`; the broker itself stays on loopback and is reached only
  by the edge.
- SSH management must listen on a separate port restricted to admin
  addresses; never reuse 443 or expose SSH to the same audience. Keep
  fail2ban `ignoreip` aligned with the admin list.
- Do not put a plain reverse proxy in front: it would terminate mTLS, hide the
  real client address, and add a second plaintext hop.

## Egress

`forward` defaults to egress `enforce` + `failClosed: true`; the template
spells this out. The server probes `probeUrls`, compares the observed egress
against `allowed` (exact IP, CIDR, or `AS<number>`), and refuses upstream
traffic when no fresh verdict exists or the address does not match.
`intervalMs` / `freshnessMs` control verdict staleness. Fill `allowed` and
`probeUrls` on the server only — the real values are sensitive.

## Notes

- Config selection: `--config <path>` wins; `OMP_REMOTE_CONFIG` is the
  fallback. The YAML schema and validation live in `src/shared/config.ts`.
- `lifecycle` (non-`none`) and `ingress.anthropicMessages` are reserved and
  rejected by config validation; this profile uses `none` / `false`.
- All placeholders and env names only: no real IPs, domains, tokens,
  certificates, or client absolute paths in this repository.

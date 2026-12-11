# @oh-my-pi/omp-remote-models

远端部署模型的统一服务端包。对外提供 OpenAI-compatible 接口（`/v1/models`、`/v1/chat/completions`）；`wire: gemini` 的 forward upstream 另提供原生 `/v1beta` Gemini 透传面。内部用 upstream 适配器区分来源：

- `serve`：远端推理端点（vLLM / LiteLLM / llama.cpp 等），模型目录来自静态配置或远端发现。
- `forward`：凭证转发网关（auth-gateway 等），凭证只存在远端；默认强制出口 IP 校验（egress `enforce` + fail-closed）。
- `wire: gemini`（v3）：forward upstream 的原生 Gemini 透传（不做 OpenAI 翻译）；只允许 `/v1beta/models` 四类原生路由，且不进入 OpenAI `/v1` 目录。

本包提供配置解析、模型目录/路由 helper、upstream registry、OpenAI-compatible 服务端（`omp-remote`）与 UK 侧 tools-broker（`omp-remote-tools`）。`src/upstreams/{serve,forward,gemini}.ts` 是 upstream 适配器；Gemini 面只在 `/v1beta` 原生暴露。

## 目录

```text
src/shared/config.ts    YAML 加载 + 严格校验（parseConfig / loadConfig）
src/shared/types.ts     配置与运行时契约（ServerConfig / UpstreamAdapter / EgressGate ...）
src/shared/models.ts    前缀、ExposedModel、OpenAI model JSON、路由、/v1 与 /v1beta 路径匹配
src/upstreams/registry.ts  createAdapter(config) -> serve / forward / gemini adapter
src/upstreams/{serve,forward,gemini}.ts  upstream 适配器
src/server/             omp-remote 入口（TLS / auth / limits / routes / log）
src/egress.ts           每 upstream 的出口 IP 门控
src/tools-broker/       omp-remote-tools 入口 + broker/config/protocol
test/config.test.ts     配置校验与 helper 测试
test/tools-broker-config.test.ts  tools-broker 配置 env 回退/loopback/token 测试
```

## 配置摘要

顶层字段：`version: 1`、`server`、`upstreams`（至少 1 个，id 唯一）、`tools.enabled`（默认 false）。

```yaml
version: 1
server:
  listen: "127.0.0.1:8787"        # host:port；公网见下方 mTLS 配置
  tls: { certPath: "<cert>", keyPath: "<key>" }
  auth:
    mode: bearer                   # loopback 可省略，默认 none
    clients:
      - id: <client-id>
        tokenEnv: OMP_REMOTE_TOKEN # 只写环境变量名，不写 token
        allowModels: ["<prefix>/<model-id>"]
  limits:
    maxBodyBytes: 33554432
    maxConcurrentStreams: 8
    requestsPerMinute: 120
    upstreamTimeoutMs: 600000
upstreams:
  - id: <upstream-id>
    type: serve                  # serve | forward
    baseUrl: "https://<upstream-host>/v1"  # 可带 /v1；拼接时不会重复
    auth: { type: bearer, tokenEnv: UPSTREAM_TOKEN }
    models:
      source: static             # static | discover
      prefix: "<prefix>/"        # 暴露 id = prefix + 原始 id；默认空
      entries:
        - id: <model-id>
    health: { path: /healthz, intervalMs: 30000, timeoutMs: 5000 }
    egress:
      policy: enforce            # enforce | monitor | off；serve 默认 monitor，forward 默认 enforce
      failClosed: true
      probeUrls: ["https://<ip-echo-host>/"]
      allowed: ["<ip-or-cidr-or-asn>"]
      intervalMs: 10000
      freshnessMs: 15000
tools:
  enabled: false
  # Enabled form (all four fields required; default path shown):
  # path: /v1/tools/bridge
  # upstreamUrl: "ws://127.0.0.1:<broker-port>/v1/tools/bridge"
  # clients:                      # edge tools tokens, one per device
  #   - id: "<device-id>"
  #     tokenEnv: OMP_REMOTE_TOOLS_CLIENT_TOKEN
  # upstreamTokenEnv: OMP_REMOTE_TOOLS_BRIDGE_TOKEN
```

公网（v3 `uk-forward`）必须使用 mTLS + per-device bearer：

```yaml
server:
  listen: "0.0.0.0:443"
  tls:
    certPath: "<server-cert>"
    keyPath: "<server-key>"
    clientCaPath: "<client-ca-bundle>"   # 只放 client CA 公钥；CA 私钥离线
    requireClientCert: true              # 无有效客户端证书则握手失败
  auth:
    mode: mtls+bearer                    # 客户端证书 AND bearer，缺一不可
    clients:
      - id: "<device-id>"                # 仅用于 token/allowModels；不与证书 CN 绑定
        tokenEnv: OMP_REMOTE_CLIENT_TOKEN
        allowModels: ["<prefix>/<model-id>"]
  limits: { maxBodyBytes: 33554432, maxConcurrentStreams: 8, requestsPerMinute: 120, upstreamTimeoutMs: 600000 }
```

路由面固定，不是配置项：`/v1/models`、`/v1/chat/completions`；`wire: gemini` 的 upstream 只允许四条原生 Gemini 路由（见下），查询只允许 `alt=sse`。其它路径一律 404，不存在任意上游路径透传。

校验规则：

- 非 loopback `listen`（`localhost` / `127.0.0.1` / `::1` 之外）必须同时有 `server.tls`（含 `clientCaPath`、`requireClientCert: true`）和 `auth.mode: mtls+bearer`；仅 bearer 的公网配置被拒绝。loopback 可省略 TLS/auth，默认 `none`。
- `tools.enabled: true` 时必须给出 `path`（以 `/` 开头、精确匹配、无 query/尾随斜杠、不得遮蔽模型路由）、`upstreamUrl`（只能是 loopback 的 `ws://`，`wss://` 仅限 loopback）、至少一个 `clients[].tokenEnv` 和 `upstreamTokenEnv`。工具 token 与模型 token 使用独立命名空间：同一 `tokenEnv` 名称或相同 token 值都会在启动前被拒绝；token 缺失或短于 16 字符拒绝启动。
- `upstreams[].wire`（v3）可选；`wire: gemini` 仅用于 `type: forward`，上游只允许 `/v1beta/models`、`/v1beta/models/<model>`、`:generateContent`、`:streamGenerateContent`，查询只允许 `alt=sse`，且该 upstream 不进入 OpenAI `/v1` 目录。
- `forward` 未写 egress 时默认 `enforce` + `failClosed: true`；`serve` 默认 `monitor`。
- `discover` 模式用 `discoveryPath`（默认 `/v1/models`）拉模型列表。
- `lifecycle.type` 除 `none` 外、`ingress.anthropicMessages: true` 均为预留，配置时报错 `reserved but not implemented in v1`。
- 静态模型的暴露 id 全局唯一；同一 upstream 内原始 id 唯一。
- `baseUrl` 只允许 http/https 绝对地址，不能带 query/fragment/凭证；`joinUpstreamUrl()` 负责正确拼接 `/v1`。
- 上游 `baseUrl` 的传输下限：`auth.type` 为 `bearer` 或 `inject` 且主机不是 loopback 时必须 `https`（`wire: gemini` 同规则）；loopback `http` 允许（SSH 隧道/本机引擎）；无凭证的上游仍可用 `http`。
- 客户端侧：非 loopback 的 `baseUrl` 必须 `https`；配置任一 `tls.*File` 时任何主机都强制 `https`；只有 loopback 且未配置 TLS 文件时才允许 `http`。

## Gemini forward（v3）

```yaml
upstreams:
  - id: <gemini-upstream-id>
    type: forward
    wire: gemini
    baseUrl: "https://<gemini-gateway-host>/"
    auth: { type: inject, tokenEnv: GEMINI_API_KEY, header: x-goog-api-key }
    models: { source: static, entries: [{ id: "<gemini-model-id>" }] }
    egress: { policy: monitor, failClosed: false, probeUrls: [], allowed: [] }
```

- 原生 Gemini 透传，不做 OpenAI 翻译；gemini-wire upstream 不进入 OpenAI `/v1/models` 目录，也不能经 `/v1/chat/completions` 调用。
- 边缘凭证是 mTLS 客户端证书 + 设备 bearer；原生 Gemini SDK 可把同一枚边缘 token 放在 `x-goog-api-key` 里。真正的 Gemini key 由服务器注入上游 `x-goog-api-key`，客户端永远看不到。
- 路由固定允许：`GET /v1beta/models`、`GET /v1beta/models/<model>`、`POST /v1beta/models/<model>:generateContent`、`POST /v1beta/models/<model>:streamGenerateContent`；查询参数只允许 `alt=sse`。
- 模型元数据用 `source: static`，按原生 Gemini id 填写，`allowModels` 同用原生 id；不安装 agy（antigravity-cli），不建会话库，历史只在本机 `~/.omp`。

## 契约摘要

```ts
UpstreamAdapter {
  id; type;
  start(): Promise<void>; stop(): Promise<void>;
  status(): UpstreamStatus;
  refreshModels(): Promise<ExposedModel[]>;
  handle(req: Request, ctx: RequestContext): Promise<Response>;
}
RequestContext { clientId; route; model: ExposedModel; signal: AbortSignal; startedAt: number }
EgressGate { ensure(): Promise<{ ok: boolean; reason?: string }>; status(): unknown; stop(): Promise<void> | void }
```

适配器工厂：`createForwardAdapter(config: UpstreamConfig): UpstreamAdapter`、`createServeAdapter(config: UpstreamConfig): UpstreamAdapter`。传入的是 `parseConfig()` 归一化后的配置（默认值已补齐）。

## 工具桥 edge 代理（可选，默认关闭）

`tools.enabled: true` 时，edge 在现有 443/mTLS listener 上多开一个精确 WebSocket 路由：

```text
设备 OMP bridge（client cert + edge tools token）
  └─ wss://<gateway>/v1/tools/bridge
       └─ omp-remote edge：mTLS 已在 TLS 层校验；再验 tools token（独立命名空间）
            └─ ws://127.0.0.1:<broker-port>/v1/tools/bridge
                 Authorization: Bearer <upstreamTokenEnv 的值>
                 └─ omp-remote-tools（loopback）
```

- 只代理这一条路由；`/v1/tools/exec`、`/v1/tools/cancel` 不经过 edge。
- 同一时刻只允许一个 bridge；已有连接时返回 `409`。
- upstream 未 open 前缓存客户端帧，上限 512 KiB，超限关闭 `1009`；upstream 连接失败或断开关闭 `1011`。
- 日志只记录 open/close/error/clientId/remote 等元数据，不记录帧内容、argv、输出或 token。

## tools-broker（UK 侧）

`src/tools-broker` 是独立进程 `omp-remote-tools`：在 loopback 上提供 HTTP/WS API。启用 `tools` 后，公网 edge（`omp-remote`，443/mTLS）在 `/v1/tools/bridge` 接受设备 WSS，再用 broker bridge token 代理到 loopback broker；broker 仍只 bind loopback，从不主动连接本机，也不把 `/v1/tools/exec` / `/v1/tools/cancel` 暴露到公网。edge 不转发设备的 Authorization、证书或 token，只注入自己的 bridge token。

配置文件名优先取 `OMP_REMOTE_TOOLS_CONFIG`，未设置时回退旧部署的 `UK_TOOLS_CONFIG`；字段不变：

```json
{
  "bind": "<loopback-host:port>",
  "tokenEnv": "OMP_REMOTE_TOOLS_TOKEN",
  "execTokenEnv": "OMP_REMOTE_TOOLS_EXEC_TOKEN",
  "heartbeatMs": 20000,
  "helloTimeoutMs": 5000,
  "jobTimeoutMs": 30000,
  "maxOutputBytes": 262144,
  "maxConcurrentJobs": 4,
  "maxBodyBytes": 65536,
  "tls": { "certPath": "<pem-file>", "keyPath": "<key-file>" }
}
```

- `bind` 必须解析到 loopback 接口，否则启动失败。
- `tokenEnv` / `execTokenEnv` 只写环境变量名；token 至少 16 字符，不落盘、不写日志，比较使用不按长度短路的常量时间实现。
- 省略 `execTokenEnv` 时 broker 回退使用 `tokenEnv`（bridge token），保留旧部署行为；新部署应显式给出独立 exec token 并只把它交给本机调用方。
- 单 bridge：另一个 bridgeId 会被拒绝，同 id 新连接替换旧连接；心跳三次未响应即断开。
- 输出只在内存聚合，按 `maxOutputBytes` 截断；日志只含 job 元数据（id、状态、耗时、退出码、截断），不含 argv/cwd/env/stdout/stderr。
- API：`GET /healthz`、`POST /v1/tools/exec`、`POST /v1/tools/cancel`（bearer，loopback only）、`GET /v1/tools/bridge`（WebSocket upgrade，协议 v1；公网部署中由 edge 用 bridge token 拨入，设备侧的 `extensions/remote-models` bridge 则连 edge 的 `wss://<gateway>/v1/tools/bridge`）。

```bash
bun run build:tools     # dist/omp-remote-tools
OMP_REMOTE_TOOLS_CONFIG=<config-file> OMP_REMOTE_TOOLS_TOKEN=<secret> ./dist/omp-remote-tools
```

## 部署 profile

```text
deploy/profiles/uk-forward/      forward: 443 + mTLS (client CA) + per-device bearer, egress enforce,
                                 hardened systemd, fail2ban, Gemini variant (config.gemini.example.yaml)
deploy/profiles/volc-serve/      serve: loopback/private only (no public mTLS), static models,
                                 /health/liveliness
deploy/profiles/local-loopback/  loopback + auth.mode none, dev/tunnel/fake-upstream only
```

- Examples contain only `<placeholder>` values and env names. Real server config stays in `/etc/omp-remote` (mode 600), client config in `~/.omp`; neither enters git.
- Config selection: `--config <path>` wins, `OMP_REMOTE_CONFIG` is the fallback; validation lives in `src/shared/config.ts`.
- `local-loopback` parses as-is and is the fixture for local-engine benchmarks and fake-upstream integration tests; the other profiles are copy-and-fill templates.
- `lifecycle` types other than `none` and `ingress.anthropicMessages` are v1 design space only; config validation rejects them (`reserved but not implemented in v1`).
- Details: `docs/custom/uk-relay.md`, sections 13 (v2 profiles) and 14 (v3 mTLS/Gemini security).

## 安全与保密边界（v3）

- 公网面 = 标准 OpenAI-compatible 网关 + mTLS + bearer + 固定路由 allowlist + per-client 限流；不靠协议隐藏，不引入自定义 wire 混淆。
- 证书：离线 CA；服务器只放 server certificate/key + client CA 公钥；每台设备独立 client certificate/key，90 天轮换；客户端证书/key 只放本机 `~/.omp`，不进 git。
- mTLS 是准入层：握手只证明对端持有 CA 签发的证书；bearer token 负责客户端身份、模型 allowlist、限流和独立吊销。证书 CN **不**与 `clients[].id` 绑定，也不参与鉴权；需要硬吊销时可后续加 CRL 或 CN 绑定。
- `/healthz` 是公开的最小元数据面：只返回 upstream id/type、ready 状态和模型数量，不含 URL、token 或错误详情；它没有鉴权。若需更严，后续可拆分独立鉴权面，当前不要把它当作已鉴权。
- 工具桥默认关闭（`tools.enabled: false`），是独立进程和独立 token；客户端 `bridge.allowInsecureWs` / `bridge.tls.rejectUnauthorized: false` 仅用于开发。
- systemd（uk-forward）：`LimitCORE=0`、`MemorySwapMax=0`、`PrivateTmp=true`、`NoNewPrivileges=true`、`ProtectSystem=strict`、`UMask=0077`；`UnsetEnvironment=PI_REQ_DEBUG`。
- 日志只有元数据：无 body、无 header、无 token；不建会话库。
- TLS 在 relay 终止，进程内存必然可见明文；这是第三方 API 中转的固有边界，不能承诺零可见。
- `tools.enabled` 默认 `false`；tool broker 独立进程、独立 token，不在模型路径上。

## 构建与测试

```bash
bun test
bun run check:types
bun run build           # dist/omp-remote（server）+ dist/omp-remote-tools
bun run build:tools     # 只构建 src/tools-broker -> dist/omp-remote-tools
```

## 敏感信息

配置里只出现环境变量名（`tokenEnv`）。真实 token、证书、出口白名单、主机地址放在仓库之外：客户端 `~/.omp`，服务端 `/etc`。仓库内的示例只用 `<placeholder>` 和 env 名。

# OMP Remote Models / UK Relay 方案

状态：Draft（v2 部署；v3 安全与 Gemini 章节见 §14；v4 工具桥 mTLS 见 §15）  
日期：2026-12-10（v2 更新 2026-12-11；v3 章节追加 2026-12-11；v4 章节追加 2026-12-11）  
范围：把「远端部署模型」统一成一个 provider 面：`serve`（远端算力推理）与 `forward`（远端凭证转发）；UK 只是 `forward` 的一个部署 profile。

## 0. v2 方向

```text
本机 OMP
└─ extensions/remote-models（薄适配器）
     └─ packages/remote-models（唯一服务端项目）
          ├─ shared：配置 schema、模型目录、协议
          ├─ server：TLS、鉴权、限流、发现、健康、路由、SSE 代理
          ├─ upstreams/serve：vLLM / LiteLLM / llama.cpp 等远端推理端点
          ├─ upstreams/forward：auth-gateway 等凭证转发端点
          └─ tools-broker（可选，默认关闭）
```

- `serve` 与 `forward` 对外都表现为 OpenAI-compatible `/v1/models`、`/v1/chat/completions`；差异只在 upstream 适配器内部。
- `forward` 默认强制 egress `enforce` + fail-closed；`serve` 默认只观察出口，不绑定账号风控。
- UK 专有内容（Codex 凭证、egress 白名单、fail2ban、443）放部署 profile；包本身不出现 UK 语义。
- 设计空间预留、第一版不实现：
  - Anthropic `/v1/messages` passthrough（配置里保留 ingress 字段，先只做 OpenAI-compatible）。
  - `<volc-llm-checkout>` 生命周期融合（保留 `lifecycle` adapter 接口，先支持 `none`；不做云资源编排）。
- 部署模板必须脱敏：示例只用占位符和 env 名；真实地址、token、证书、白名单只留在本地配置（客户端 `~/.omp`，服务端 `/etc`），不进 git。
- 旧有 UK-only 章节保留作为 profile 背景和验证记录，具体实现以本节与新的 `packages/remote-models` 为准。

## 1. 目标与非目标

目标：

- Codex OAuth access/refresh token、account id、broker 凭证只存在 UK。
- 对话历史、session、附件、工具输出只写本机 `~/.omp`。
- 本机 OMP 通过 HTTP/SSE 调用 UK gateway 做模型转发。
- UK tool-broker 可通过出站 WSS 反向调用本机 bash，本机不开放入站端口。
- 功能以 OMP provider/extension 形式集成，不另起一套 agent。

非目标：

- 不把完整 OMP 工程、`node_modules`、`target` 同步到 UK。
- 不在每个模型/工具请求里 `ssh host "python -c ..."`。
- 不把 Codex token 复制到本机，也不让本机直连 OpenAI。
- 不在 UK 建 session DB 或保存 transcript。

## 2. 拓扑

```text
本机 OMP（agent loop / tools / session store）
  ├─ HTTPS/SSE  /v1/pi/stream  + gateway client token
  │    └─ ssh -L 8787 → UK auth-gateway localhost:8787
  │         ├─ auth-broker localhost:8788（Codex OAuth SQLite）
  │         └─ UK 出口 → Codex/OpenAI 上游（SSE/WS）
  │
  └─ 出站 WSS  /v1/tools/bridge + session token
       └─ ssh -L 8789 → UK tool-broker localhost:8789
            └─ exec → 本机 executor → stdout/stderr/result
```

- UK 服务只 bind `localhost`，由 SSH 隧道接入。
- 本机只主动拨出；UK 不主动 SSH 进入本机。
- 模型网关和 tool-broker 分进程、分端口、分 token。

## 3. 组件

### 3.1 UK：auth-broker（复用 OMP）

```bash
omp auth-broker serve --bind=localhost:8788
```

- 凭证存 UK 本机 SQLite；Codex 登录在 UK 完成。
- 负责 OAuth refresh；access token 短生命周期，refresh token 不出 UK。
- 多账号/workspace 时由 broker snapshot 管理；本机看不到任何 provider token。

### 3.2 UK：auth-gateway（复用 OMP）

```bash
OMP_AUTH_BROKER_URL=http://localhost:8788 \
OMP_AUTH_BROKER_TOKEN=... \
omp auth-gateway serve --bind=localhost:8787 \
  --clients=/etc/omp-uk/gateway-clients.json
```

- 路由：`/v1/pi/stream`、`/v1/chat/completions`、`/v1/responses`、`/v1/messages`、`/v1/models`。
- 本机优先用 `/v1/pi/stream`，保留 canonical Context/局部字段。
- 无状态：每次请求自带 context；不建会话表、不落 prompt/response。
- 仅使用 gateway client token 鉴权；与 Codex token、broker token 分离。

### 3.3 UK：tool-broker（新增）

```text
POST /v1/tools/exec   (gateway client 或独立 tool token)
  → 查找在线本机 bridge
  → WSS tool.exec {id, argv, cwd, timeoutMs, envAllowlist}
  → 本机执行并流式返回
```

- 结构化 argv，不接受 shell 字符串。
- cwd 限定 repo/worktree；命令 allowlist（或显式 `--allow-any`）。
- 超时、输出上限、取消；审计只在本地。
- UK 只记录 job id/耗时/exit code，不记录输出或对话内容。

### 3.4 本机：OMP `uk-relay` 扩展

- `uk-relay status`：gateway `/healthz`、模型目录、隧道、token 过期时间。
- `uk-relay bridge`：出站 WSS 到 tool-broker；实现 exec/timeout/cancel。
- Provider：指向 `http://localhost:8787/v1/pi/stream`，使用 gateway client token。
- 硬拦截：发现本机存在 Codex OAuth/API key 或直连 OpenAI 的 provider，拒绝启动 remote 模式。
- 会话历史、工具结果仍由本机 OMP 原生 session store 管理。

## 4. 请求与凭证流

1. 本机构建 canonical Context（messages/system/tools/options）与 model selector。
2. `POST /v1/pi/stream` 到 UK gateway，带 gateway client token。
3. Gateway 解析请求，按 `provider/model` 选择模型。
4. Gateway 从 broker-backed AuthStorage 取 Codex OAuth access token；需要时刷新。
5. OMP `openai-codex-responses` provider 以 UK 出口调用 Codex/OpenAI 上游（Responses/WS 细节由 provider 处理）。
6. 上游事件流回 gateway；gateway 编码 `AssistantMessageEvent` SSE 回本机。
7. 本机 OMP 消费事件并写本地历史；UK 不写历史。
8. 401 时只由 UK 的 refresh token 刷新并重试；本机不参与。

禁止：

- 本机请求体里出现 Codex access/refresh token。
- 本机配置 `OPENAI_API_KEY` 或 Codex OAuth 登录。
- 本机 `PI_PROXY`/provider 回退到直连 OpenAI。

## 5. 历史边界

| 数据 | 位置 | 持久化 |
|---|---|---|
| Codex access/refresh token、account id | UK broker SQLite | UK 是 |
| gateway/broker client token | UK 生成，本机只存 gateway token | 按需 |
| session、transcript、附件、工具输出 | 本机 `~/.omp` | 本机是 |
| 模型请求/响应 | 本机 ↔ UK 传输 | 仅内存 |
| UK gateway 日志 | UK | 仅元数据，禁止 body |

说明：模型调用必然让 UK gateway 在内存中看到 prompt/response；这里保证的是**不持久化、不建会话库、不写 body 日志**。若要求 UK 连瞬时内容都看不到，只能 UK 本机跑模型，无法远端转发。

## 6. 代码与部署管理

### 6.1 目录

```text
services/uk-relay/        # 可选：auth-gateway 包装/健康检查
services/uk-tools/        # tool-broker
extensions/uk-relay/      # 本机 OMP 扩展/provider/status/bridge
deploy/uk-relay/          # systemd units、env.example、install.sh
docs/custom/uk-relay.md   # 本文
```

### 6.2 构建时机

- 只有 `services/*` 或依赖锁变化时才构建。
- 本机/CI 执行：

```bash
bun build services/uk-tools/src/index.ts \
  --compile --target=bun-linux-x64 \
  --outfile dist/omp-uk-tools-$(git rev-parse --short HEAD)
```

- OMP 现成 auth-broker/auth-gateway 不自行编译，使用固定版本 OMP 发行包。
- UK 不安装 Bun 工具链，不在运行时/请求路径编译。

### 6.3 发布与回滚

```bash
rsync dist/omp-uk-tools-<sha> <uk-server>:/opt/omp-uk/releases/<sha>/
ssh <uk-server> 'ln -sfn /opt/omp-uk/releases/<sha> /opt/omp-uk/current'
ssh <uk-server> 'systemctl restart omp-uk-tools'
```

- 制品按 git SHA 命名；校验 SHA256。
- systemd：`omp-uk-broker`、`omp-uk-gateway`、`omp-uk-tools`。
- 配置 `/etc/omp-uk/`，密钥 `600`；不随制品发布。
- 回滚 = 切回旧 `releases/<sha>` 软链 + 重启。

本机隧道由 `uk-tunnels.service` 管理：

```text
-L 8787:localhost:8787   # model gateway
-L 8789:localhost:8789   # tool-broker
```

## 7. 安全验收

必须全部通过：

1. 本机 `env`、`~/.omp`、`models.yml` 无 Codex access/refresh token。
2. UK `~/.omp` 无 session/transcript/conversation 文件。
3. UK gateway 日志无 prompt/response body。
4. `ss -lntp`：8787/8788/8789 只监听 localhost。
5. 本机抓包：只连 SSH 和 localhost，无直连 OpenAI。
6. 停 UK gateway → 模型失败，但本地历史仍可读。
7. 断 tool-bridge → server bash 失败，正常聊天不受影响。
8. 轮换 gateway/tool token，旧 token 立即失效。
9. tool-broker：cwd 逃逸、命令不在 allowlist、超时、输出截断、敏感 env 均被拒绝/清洗。

## 8. 落地阶段

- P0：UK broker + gateway；本机隧道 + `/v1/pi/stream` provider；完成验收 1–5。
- P1：本机 `uk-relay` status/doctor、直连拦截；确认历史只在本地。
- P2：UK tool-broker + 本机 bridge；完成反向 bash 和验收 6–9。
- P3（可选）：若必须 UK 侧 agent loop，再做无状态 remote runtime；不在 P0/P1 混入。

## 9. 待确认

- 本机 OMP 是否已有可配置的 pi-native provider；若无，需在 `extensions/uk-relay` 加 adapter。
- Codex OAuth 在 headless UK 的登录流程（device code / `auth-broker login --via`）。
- gateway body/log 级别与 redaction 的具体配置。
- tool-broker 是否允许任意命令，还是只 allowlist；默认 allowlist。
- Codex 上游 WS 在 gateway 中的超时/重连策略。

## 10. P0 验证记录（2026-12-10）

- 客户端扩展已落地：`extensions/uk-relay/`，仅从 `OMP_UK_RELAY_CONFIG` 指向的外部 JSON 读取 base URL、token 环境变量和模型；仓库内无 IP、token、密钥或绝对路径。
- UK 制品由本地干净 HEAD（`09e83a87a7`）交叉构建为 linux-x64，连同 native addon 同步到 `/opt/omp-uk/releases/<sha>/`；未使用官方二进制。
- 用 UK 本机 mock gateway（loopback）验证完整链路：本机 OMP 扩展 → SSH 隧道 → UK mock → `mock-ok`，未访问 Codex/OpenAI。
- 真实 auth-broker 尚未启动：干净构建在空配置下报 `auth.maxInFlightPerCredential` 校验错误，需要先修这个默认配置问题；mock 验证不依赖它。
- 当前制品是 `omp` 二进制 + `pi_natives.linux-x64.node` 两件套；若要真正单文件，需要修 build 的 addon 嵌入路径。

## 11. P1 验证记录（2026-12-10）

- 只读 status/doctor 已落地：`extensions/uk-relay/status.ts`。交互命令 `/uk-relay-status`；`OMP_UK_RELAY_STATUS=1` 时在扩展加载期把同一份报告写到 stderr 和 OMP 日志；token 只报告是否设置，不打印值。
- 检查项：配置路径与 JSON、必需字段（baseUrl、tokenEnv、models）、tokenEnv 对应环境变量是否设置、gateway `/healthz` 与 `/v1/models` 可达性。探测只用配置中的 baseUrl，不跟随重定向；源码无编译进内的 URL、IP 或路径。
- mock 复验：UK mock gateway 已停，改用仓库外的本机临时 loopback mock（临时配置与 mock 均在仓库外）。`omp -p --model uk-relay/mock-model` 返回 `mock-ok`；startup doctor 全项 OK；负例（配置缺失、token 未设置、gateway 不可达）均报告 FAILED。
- 安全扫描（`extensions/uk-relay/`、`deploy/uk-relay/`、本文件）：无 IP 字面量、无令牌/密钥字面量、无绝对客户端路径；扩展源码无编译进内的 http(s) URL。
- 客户端配置仍只在仓库外：`~/.config/omp-uk/*.json`（mode 600）；仓库内只有占位符与 `tokenEnv` 名称，`OMP_UK_RELAY_CONFIG`/`OMP_UK_RELAY_TOKEN` 由启动者在外部提供。
- 本机只经 SSH/localhost：`uk-tunnels.service` 的 `-L` 全部指向 UK 侧 loopback，监听仅在本机 loopback。
- 未完成：P1 的“直连拦截”（检测本机 Codex 登录态/上游 key 并拒绝 remote 模式）不在本次改动内；隧道状态与令牌过期时间检查也未实现。

## 11. 当前实现状态（2026-12-10）

- UK `omp-auth-broker` / `omp-auth-gateway` 已起，loopback health 200；broker 无任何 provider 登录，`/v1/models` 为空。
- UK `current` 已切到本地构建的单文件 release（native addon 内嵌）；服务仍正常。
- 客户端 `extensions/uk-relay` 已提供 provider 和 `/uk-relay-status`（headless：`OMP_UK_RELAY_STATUS=1`），mock provider 验证通过。
- P2 `extensions/uk-tools` + `services/uk-tools` 已实现并通过 mock 安全测试（allowlist/cwd/超时/取消/输出上限/loopback/token），但**未启用 systemd 单元**；真实启用前需外部 config/token 和明确授权。
- 编译修复：`compile-binary.ts` 用 `Bun.resolveSync` 解析 native 目录，构建产物为真正单文件；主仓已落该修复，未 commit。

## 12. P2 假 Codex 端到端验证（2026-12-10）

目的：不登录真实 Codex、不发任何 OpenAI 请求的前提下，验证「本机 OMP ↔ UK 上游 ↔ 本机工具执行」的闭环。

- UK 侧 `fake_codex.py`：OpenAI 兼容假上游，只监听 loopback。首轮对任意对话返回 `bash {"command":"whoami"}` 的 tool_call；收到 tool 结果后回复 `yes, i get <其中读到的内容>`。
- 本机 OMP 加载 `extensions/uk-relay`，provider 指向经 SSH 隧道转发的假上游，`--tools=bash --auto-approve`，单轮提问。
- 结果：本机执行 `bash whoami`，假上游收到结果并通过 relay 回复 `yes, i get <user>`。说明 tool_call 由本机执行、结果经 UK 往返，链路闭环。
- 全程无 Codex 登录、无真实上游请求；假上游与隧道均为临时，验证后停止。

## 13. v2 实现说明（2026-12-11）

本节只补充 v2 的部署 profile 与使用方式；历史记录（P0/P1/P2、旧 UK-only 流程）保持原样，仍以 `packages/remote-models` 为实现准绳。

### 13.1 serve 与 forward 的差异

| 维度 | `serve` | `forward` |
|---|---|---|
| upstream | vLLM / LiteLLM / llama.cpp 等推理端点 | auth-gateway 等凭证转发网关 |
| 凭证 | 远端引擎自己的 token（`auth.type: bearer` 或 `none`） | 网关持有 provider OAuth；客户端只见 gateway client token |
| 模型目录 | `static` 或 `discover` | 通常 `static` + 前缀 |
| egress 默认 | `monitor`，不绑定账号风控 | `enforce` + `failClosed: true` |
| 典型 profile | `volc-serve`、`local-loopback` | `uk-forward` |

两者对外完全一致：`/v1/models`、`/v1/chat/completions`（OpenAI-compatible + SSE）。差异只在 upstream 适配器内部，客户端按同一套 provider 配置。

### 13.2 部署 profile

```text
packages/remote-models/deploy/profiles/
├── uk-forward/      443 + mTLS + bearer、forward upstream、egress enforce、
│                    env.example、serve/tools 两个 systemd unit、fail2ban filter/jail
├── volc-serve/      serve + static 模型、/health/liveliness、262144/1000000 上下文示例
└── local-loopback/  loopback + auth.mode none，仅开发/隧道/假上游联调
```

- 旧 `deploy/uk-relay/` 未删除，作为 `uk-forward` 模板的来源与历史参考；清理另做。
- 全部示例只含 `<placeholder>` 和环境变量名（`tokenEnv`），不含真实 IP、域名、token、证书或客户端绝对路径。
- 真实运行配置只在仓库外：服务端 `/etc/omp-remote/`（`config.yaml`、`remote.env`，mode 600），客户端 `~/.omp/`。
- 敏感值（证书路径指向的文件、网关 token、egress 白名单、SSH 管理地址）一律由部署者在服务器填写。

### 13.3 config 选择方式

- 服务端二进制约定：`omp-remote serve --config <path>`；`--config` 优先，`OMP_REMOTE_CONFIG` 作为回退。
- 校验入口是 `src/shared/config.ts` 的 `loadConfig(path)` / `parseConfig(text)`；`version` 必须为 `1`，未知字段直接报错。
- 非 loopback `listen` 强制 `server.tls` 与 `server.auth.mode: mtls+bearer`（v3 规则；v2 曾只要求 bearer）；loopback 可省略，默认 `auth.mode: none`。
- 上游 `baseUrl`：`auth.type` 为 `bearer` 或 `inject` 且主机不是 loopback 时必须 `https`（`wire: gemini` 同规则）；loopback `http` 允许；无凭证上游可用 `http`。
- 客户端 `baseUrl`：非 loopback 必须 `https`；配置任一 `tls.*File` 时强制 `https`（任何主机）；只有 loopback 且无 TLS 文件时允许 `http`。TLS 代理拒绝 `http` 远端，不会启动后再标记 mTLS。
- profile 是「复制后填写」的模板，不是可直接运行的配置（`local-loopback` 除外，它可原样解析）。

### 13.4 设计空间（v1 不实现）

- **Anthropic `/v1/messages` passthrough**：`upstreams[].ingress.anthropicMessages: true` 仅预留；v1 配置校验直接拒绝（`reserved but not implemented in v1`）。对外只有 OpenAI-compatible 面。
- **volc lifecycle**：`upstreams[].lifecycle.type` 仅接受 `none`；`ssh` / `volc` 仅作为未来「启停远端引擎」的 adapter 接口设计空间，v1 不做任何云资源编排。
- 两者都不应写进可运行配置；文档与 profile 中的说明只是边界声明。

### 13.5 用 fake upstream 联调

不登录真实 provider、不访问真实上游：

1. 在本机或服务器 loopback 起一个 OpenAI-compatible 假上游，响应 `GET /v1/models` 与 `POST /v1/chat/completions`（可回显模型、消息、路径，便于检查前缀剥离与 `/v1` 拼接）。
2. 用 `local-loopback/config.example.yaml`：启用注释掉的 `local-forward` upstream（或把 `local-engine` 的 `baseUrl` 指向假上游端口）。
3. 客户端指向 `http://127.0.0.1:<listen-port>/v1`，模型名用 `forward/mock-model` 或 `local/<model>`。
4. 检查 `/v1/models`、流式 chat、以及 `ss -lntp` 仅监听 loopback；`joinUpstreamUrl()` 保证 baseUrl 已带 `/v1` 时不重复拼接。
5. 历史 P2 的假 Codex 端到端验证（第 12 节）仍是 `forward` 链路的参考做法。

### 13.6 测试命令

在 `packages/remote-models`：

```bash
bun test
bun run check:types
```

直接校验可原样解析的示例（`local-loopback`）：

```bash
bun -e 'import { readFileSync } from "node:fs"; import { parseConfig } from "./src/shared/config.ts"; parseConfig(readFileSync("deploy/profiles/local-loopback/config.example.yaml", "utf8")); console.log("ok")'
```

`uk-forward` / `volc-serve` 含占位符，需复制到仓库外填写后再校验；不要把填写后的文件提交。

### 13.7 脱敏检查

提交前对 profile、README 与本文件做一次扫描，确认无：

- IPv4/IPv6 字面量（loopback `127.0.0.1` / `::1` 除外，用于示例与测试）；
- 真实域名或主机名（示例统一用 `<placeholder>`）；
- token、私钥、证书内容（只出现 env 名与 `<tls-cert-path>` 占位）；
- 客户端家目录等本机绝对路径（仓库内只写 `~/.omp`、`/etc/omp-remote` 约定）。

## 14. v3：mTLS 强制、Gemini forward 与保密边界

状态：Draft（2026-12-11）。第 13 节的 v2 部署说明继续有效；本节是公网部署的安全基线，`uk-forward` 以本节为准，`volc-serve` / `local-loopback` 保持 loopback / 内网，不承载 mTLS 公网面。

### 14.1 安全基线

公网面是一个**标准 OpenAI-compatible 网关 + mTLS + bearer + 路由 allowlist + 限流**：

- 路由面固定：`/v1/models`、`/v1/chat/completions`；配置 `wire: gemini` 的 upstream 只允许四条原生 Gemini 路由（见 §14.4），查询参数只允许 `alt=sse`。其它路径、方法或查询形状一律 `404` / `400`，不存在任意上游路径透传。
- 非 loopback `server.listen` 必须同时具备：server TLS、客户端证书校验（mTLS）、per-device bearer、模型 allowlist、路由 allowlist、per-client 限流。仅 bearer 的公网配置视为无效，仓库不提供这种示例。
- 配置字段：`server.tls.certPath` / `keyPath` / `clientCaPath` / `requireClientCert: true`；`server.auth.mode: mtls+bearer`。
- 校验顺序：TLS 握手验证客户端证书 → bearer 校验 → 限流 → 模型/路由 allowlist。缺客户端证书或证书链不受信时在握手阶段拒绝，不会进入 HTTP 层。
- mTLS 是准入层，只证明对端持有 CA 签发的证书；bearer token 负责客户端身份、模型 allowlist、限流和独立吊销。证书 CN **不**与 bearer client id 绑定，也不参与鉴权；需要硬吊销时后续再加 CRL 或 CN 绑定。
- `server.auth.clients[].allowModels` 限制每台设备可用的模型；`server.limits.requestsPerMinute` / `maxConcurrentStreams` 做 per-client 限流。
- 工具桥默认关闭（`tools.enabled: false`）。启用时复用同一个 443/mTLS listener 的 `/v1/tools/bridge`：edge 校验设备证书和独立 tools token 后，代理到仍只 bind loopback 的 broker；broker 的 exec/cancel 不暴露公网。细节见 §15。客户端 `bridge.allowInsecureWs` / `bridge.tls.rejectUnauthorized: false` 仅限开发。
- 客户端到公网网关必须 `https`；任何 TLS 文件都会强制 `https`。loopback `http` 只用于 SSH 隧道/本地开发且不得配置 TLS 文件。
- `/healthz` 是公开的最小元数据面：upstream id/type、ready 状态、模型数量；不含 URL、token、错误详情。它没有鉴权；需要更严时再拆分独立鉴权面，不要把现状写成“已鉴权”。
- **不靠协议隐藏**：不引入自定义 wire 混淆、隐写路由或"改协议名"式防护。安全性来自证书、token、allowlist 和限流，客户端只使用标准 OpenAI-compatible 或原生 Gemini 接口。

本节覆盖并取代 §13.3 中「非 loopback 强制 bearer」的公网规则；v2 的 bearer-only 配置只作为历史记录。

### 14.2 证书与轮换

- 一个离线 CA。CA 私钥不联网、不上服务器、不进 git。
- 服务器只放：server certificate/key + client CA **公钥** bundle（`server.tls.clientCaPath`）；不持有 CA 私钥。
- 每台设备独立 client certificate/key，有效期 **90 天**；到期前用同一 CA 重签并替换，新连接立即生效，无需重启服务。
- 客户端证书/key 只存本机 `~/.omp`（目录 `700`、文件 `600`），不进 git、不写进聊天或日志、不通过模型请求传递。
- 吊销：从 `server.auth.clients` 移除并重启可立即吊销 bearer；证书层面靠 90 天短周期轮换，必要时更换 client CA bundle（全体重签）或启用 CRL。当前实现不检查证书 CN、也不启用 CRL，CN 与 client id 之间没有绑定；这是准入层 + token 身份的分工，不是身份绑定。fail2ban 不是吊销机制。

生成命令（占位符；CA 命令在离线机器执行）：

```bash
# 离线 CA（一次）
openssl genpkey -algorithm ED25519 -out ca.key
openssl req -x509 -new -key ca.key -days 3650 -subj "/CN=<ca-common-name>" -out ca.crt

# 服务器证书
openssl genpkey -algorithm ED25519 -out server.key
openssl req -new -key server.key -subj "/CN=<server-name>" -out server.csr
openssl x509 -req -in server.csr -CA ca.crt -CAkey ca.key -CAcreateserial \
  -days 365 -sha256 -out server.crt \
  -extfile <(printf "subjectAltName=DNS:<server-hostname>")

# 每设备一份 client 证书（90 天）
openssl genpkey -algorithm ED25519 -out client.key
openssl req -new -key client.key -subj "/CN=<device-id>" -out client.csr
openssl x509 -req -in client.csr -CA ca.crt -CAkey ca.key -CAcreateserial \
  -days 90 -sha256 -out client.crt
```

真实主机名、设备 id、序列号和路径只留在部署环境，不进仓库。

### 14.3 服务端保密加固

`deploy/profiles/uk-forward/systemd/` 的两个 unit 都应用同一组设置：

| 设置 | 作用 |
|---|---|
| `LimitCORE=0` | 禁止 core dump（可能带出内存中的请求明文） |
| `MemorySwapMax=0` | 禁止进程内存换页到磁盘 |
| `PrivateTmp=true` | 私有 `/tmp` |
| `NoNewPrivileges=true` | 禁止提权 |
| `ProtectSystem=strict` | 除 API VFS 外只读挂载 |
| `UMask=0077` | 服务创建的文件默认仅属主可读写 |
| `ProtectHome=read-only`、`PrivateDevices=true`、空 capability 集 | 收缩服务面 |
| `UnsetEnvironment=PI_REQ_DEBUG` | 关闭 request debug（会写 header/body dump） |

日志只允许元数据字段（时间、事件、client id、upstream、model、status、duration、reason、remote 地址），类型上不包含 body、header、token。禁止在服务前加会记录 body 的反向代理。

**可见性边界**：TLS 在 relay 终止，所以 relay 进程内存中必然能看到 prompt/response 明文。这是任何第三方 API 中转的固有边界。本方案承诺的是不持久化 body/header、不记录 token、不建会话库、只写元数据日志，**不能承诺零可见**；要求连瞬时明文都不可见时，只能本机跑模型或做端到端加密（未实现）。

### 14.4 Gemini forward（`wire: gemini`）

示例：`packages/remote-models/deploy/profiles/uk-forward/config.gemini.example.yaml`。

- `type: forward` + `wire: gemini`：原生 Gemini 透传，不做 OpenAI 翻译。gemini-wire upstream 不进入 OpenAI `/v1/models` 目录，也不能经 `/v1/chat/completions` 调用；配置里只有它时，OpenAI 目录为空。
- 边缘凭证：mTLS 客户端证书 + 该设备的 bearer。原生 Gemini SDK 可把同一枚边缘 token 放在 `x-goog-api-key` 里发送；网关在这里消费它，绝不转发到上游。
- 上游凭证：`auth.type: inject`、`header: x-goog-api-key`，值只从服务器环境变量读取；客户端永远看不到真正的 Gemini key。
- 路由 allowlist 只允许四条：
  - `GET /v1beta/models`（模型列表）
  - `GET /v1beta/models/<model>`（模型元数据）
  - `POST /v1beta/models/<model>:generateContent`
  - `POST /v1beta/models/<model>:streamGenerateContent`
  查询参数只允许 `alt=sse`；其它路径/查询/方法拒绝。
- 模型元数据用 `models.source: static`，按原生 Gemini id 填写（不加 prefix）；`allowModels` 也用同一套原生 id。不依赖远端发现，也不在运行时列出其它 provider 的模型。
- egress 默认 `policy: monitor`（只观察出口，不因账号风控拒流）；出口固定时可改 `enforce` + `failClosed: true`。
- **不安装 agy（antigravity-cli），不创建会话库/transcript DB**。Gemini 调用是无状态转发；历史只在本机 `~/.omp`。

### 14.5 fail2ban

过滤器只匹配 JSON 元数据：

```json
{"ts":"<iso>","event":"auth.rejected","status":401,"durationMs":<ms>,"reason":"<missing_token|invalid_token>","remote":"<client-ip>"}
{"ts":"<iso>","event":"request.rejected","client":"<client-id>","status":429,"durationMs":<ms>,"reason":"rate_limited","remote":"<client-ip>"}
```

不记录、也不匹配 token/body/header。mTLS 握手失败发生在 HTTP 之前，可能不产生 JSON 事件；mTLS、bearer 轮换和模型 allowlist 是主控制，fail2ban 只做握手后的认证失败/限流滥用缓解。

### 14.6 验收清单

- 无客户端证书、错误证书、非同一 CA 的证书 → TLS 握手失败。
- 证书有效但 bearer 缺失/错误 → 401；token 正确但模型不在 `allowModels` → 403。
- 未知路由/方法/查询 → 404/400；Gemini upstream 只出现四条 allowlist 路由，查询只允许 `alt=sse`。
- 超过 `requestsPerMinute` 或 `maxConcurrentStreams` → 429。
- 日志扫描不到 token/body/header；`PI_REQ_DEBUG` 未设置；服务进程无多余写盘。
- 客户端证书/key 只在 `~/.omp`；仓库扫描无真实 IP、域名、token、证书或客户端绝对路径。


## 15. v4：工具桥接入公网 edge mTLS

状态：Draft（2026-12-11）。本节取代 v2/P2 中「bridge 经 SSH 隧道直连 broker」的部署方式；协议 v1 与本地策略不变。

### 15.1 拓扑与角色

```text
设备 OMP bridge（执行本机命令）
  └─ wss://<gateway>/v1/tools/bridge
       ├─ client certificate（顶层 tls.caFile/certFile/keyFile，或 bridge.tls）
       └─ Authorization: Bearer <edge tools token>
            │
            ▼
omp-remote edge（443，mTLS 在此终结）
  ├─ TLS 层校验客户端证书（server.tls.requireClientCert + clientCaPath）
  ├─ tools token 校验（与模型 token 独立命名空间）
  └─ 单一出站 WS → ws://127.0.0.1:<broker-port>/v1/tools/bridge
       Authorization: Bearer <upstreamTokenEnv>（edge 自己的 broker bridge token）
            │
            ▼
omp-remote-tools broker（loopback only）
  └─ POST /v1/tools/exec / cancel（exec token，仅本机调用）
```

- edge 只代理这一条 WebSocket 路由；不暴露 broker 的 exec/cancel。
- edge 不转发设备的 Authorization、证书或 tools token；broker 只看到 edge 注入的 bridge token。
- 同一时刻只允许一个设备 bridge；已有活动连接时新 upgrade 返回 `409`。

### 15.2 服务端配置

`tools` 默认 `enabled: false`；启用时以下字段全部必填：

```yaml
tools:
  enabled: true
  path: /v1/tools/bridge
  upstreamUrl: "ws://127.0.0.1:<broker-port>/v1/tools/bridge"
  clients:
    - id: "<device-id>"
      tokenEnv: OMP_REMOTE_TOOLS_CLIENT_TOKEN
  upstreamTokenEnv: OMP_REMOTE_TOOLS_BRIDGE_TOKEN
```

- `path` 必须精确匹配，以 `/` 开头，不得含 query/尾随斜杠，也不得遮蔽 `/healthz`、`/v1/models`、`/v1/chat/completions` 或 `/v1beta/*`。
- `upstreamUrl` 只能是 `ws://` 的 loopback 主机（`wss://` 仅限 loopback）；启动时会解析主机名，解析结果必须全部是 loopback。
- `clients` 至少一个；每个 `tokenEnv` 只写环境变量名。edge tools token 与模型 `server.auth.clients[].tokenEnv` 必须不同名；启动时若解析出的 token 值相同也会拒绝。
- `upstreamTokenEnv` 必须独立于所有 edge token。token 缺失、为空或短于 16 字符时 edge 拒绝启动。

### 15.3 帧转发语义

- 只接受 `GET` + `Upgrade: websocket`；其它方法或非 upgrade 请求返回 `426`。tools 关闭时该路径返回 `404`。
- 认证失败（缺失/错误 token，或模型 token）在 upgrade 前返回 `401`，不建立 WebSocket。
- upgrade 成功后 edge 连接 `upstreamUrl` 并注入 bridge token；upstream 连接失败关闭设备 `1011`。
- text/binary 帧双向原样转发；upstream 未 open 前缓存客户端帧，上限 512 KiB，超限关闭 `1009`。
- 设备关闭/错误 → 关闭 upstream；upstream 关闭/错误 → 关闭设备。
- 日志只记 open/close/error/clientId/remote/status 等元数据；不记录帧内容、argv、stdout/stderr 或 token。

### 15.4 客户端 bridge

```json
{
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

- `bridge.tls` 省略时继承顶层 `tls.caFile/certFile/keyFile`，同一张设备证书同时用于模型 API 和工具桥。`certFile`/`keyFile` 必须成对且为绝对路径。
- 只要配置任一 TLS 文件，`url` 必须是 `wss`；`allowInsecureWs` 只允许 loopback 的 `ws://`，仅用于本地开发。
- `bridge.tokenEnv` 是 edge tools token，不是模型 token，只在这条 WebSocket 上发送，绝不写入模型请求。
- 默认 `enabled: false`；需要人工 `/remote-models bridge connect` 或显式开启后才连接。allowlist、cwdRoot、超时、输出上限、并发上限仍由设备本地执行。

### 15.5 broker 侧

- broker 配置模板：`packages/remote-models/deploy/profiles/uk-forward/tools.example.json`；token 环境变量模板：`tools.env.example`。
- `bind` 仍必须解析到 loopback；broker 不监听公网。
- `tokenEnv` 是 edge 注入的 bridge token；`execTokenEnv` 是本机 exec/cancel 用的独立 token。省略 `execTokenEnv` 时回退到 bridge token（兼容旧部署），新部署应显式配置。
- token 比较使用常量时间实现，不按长度短路；最短 16 字符。

### 15.6 验收

- 无客户端证书 → TLS 握手失败；有效证书但 tools token 缺失/错误/使用模型 token → `401` 且未 upgrade。
- tools token 访问 `/v1/models` → `401`；模型 token 访问 `/v1/tools/bridge` → `401`。
- 有效证书 + tools token：text/binary 双向帧、upstream open 前缓存、单 bridge `409`、断连 `1011`、缓存超限 `1009`。
- 真实链路：启动 loopback broker 与 mTLS edge，设备 WSS 发送协议 v1 `hello`；本机调用 broker `POST /v1/tools/exec` 执行 `whoami`，HTTP 响应 stdout 与设备用户名一致。
- edge/broker 日志不含 token、argv、输出或帧内容。

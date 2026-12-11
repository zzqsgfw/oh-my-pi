# OMP Remote Models / UK Relay 方案（单一来源）

状态：Draft（v5）  
日期：2026-12-11  
定位：本文件是 Remote Models 的唯一设计口径；UK/relay 只是 `forward` 部署 profile。文末保留历史验证里程碑。

## 1. 目标与非目标

目标：

- 本机 OMP 通过一个 extension 使用多台 relay 上的远端模型。
- 模型 provider 名由用户定义，支持多 remote、多模型目录。
- relay 侧保留 provider 凭证；本机只持有 edge token 与 mTLS 身份。
- `connect` 自动接入远端（含首次安装），`login` 在 relay 上完成 provider 登录；配置与证书/token 变更由操作或 watcher 实时应用，不需要 reload 命令。
- bridge 默认常开，供未来 relay 侧 harness 调用本机执行；v1 按用户选择采用 permissive 策略，未来由本地 classifier 收紧。

非目标：

- 不接 agy/ACP，不在 relay 建会话库。
- 不做 OpenAI↔Gemini 翻译；Gemini 走原生 `/v1beta`。
- 不把 Codex OAuth 凭证复制到本机。
- SSH 只做 connect/bootstrap/管理，不承载模型数据面。
- Anthropic `/v1/messages` passthrough、volc 生命周期、云资源编排仅保留设计空间。

## 2. 拓扑

```text
本机 OMP
├─ .omp/extensions/remote-models
│  ├─ 多个远端 provider（provider 名用户定义）
│  ├─ OpenAI-compatible provider
│  ├─ 原生 Gemini provider
│  ├─ 每 remote 的 loopback TLS 代理（CA + mTLS）
│  ├─ bridge（默认常开，按 remote 独立）
│  └─ /remote-models status|connect|login|remove|bridge
│
└─ HTTPS/WSS 443 + mTLS + edge token
   └─ relay server
      ├─ auth-gateway → auth-broker → Codex/OpenAI
      ├─ serve upstream → vLLM / LiteLLM / llama.cpp
      ├─ Gemini upstream → 原生 /v1beta passthrough
      └─ WSS /v1/tools/bridge → loopback tool-broker
```

## 3. 客户端配置与 inventory

配置目录：

```text
~/.omp/remote-models/
├─ remotes/
│  ├─ uk.json
│  └─ volc.json
├─ uk/
│  ├─ ca.pem
│  ├─ client.crt
│  ├─ client.key          # 600
│  ├─ model.token         # 600
│  ├─ gemini.token        # 600
│  └─ tools.token         # 600
└─ ...
```

每个 remote 一个文件，由 `connect`/`remove` 管理；extension 扫描 `remotes/*.json`，用户不手维护数组。文件 600，目录 700。

示例：

```json
{
  "id": "uk",
  "provider": "uk",
  "baseUrl": "https://<relay-host>/v1",
  "tokenFile": "~/.omp/remote-models/uk/model.token",
  "tls": {
    "caFile": "~/.omp/remote-models/uk/ca.pem",
    "certFile": "~/.omp/remote-models/uk/client.crt",
    "keyFile": "~/.omp/remote-models/uk/client.key"
  },
  "gemini": {
    "enabled": true,
    "provider": "uk-gemini",
    "baseUrl": "https://<relay-host>/v1beta",
    "tokenFile": "~/.omp/remote-models/uk/gemini.token"
  },
  "bridge": {
    "enabled": true,
    "url": "wss://<relay-host>/v1/tools/bridge",
    "tokenFile": "~/.omp/remote-models/uk/tools.token",
    "tls": {
      "caFile": "~/.omp/remote-models/uk/ca.pem",
      "certFile": "~/.omp/remote-models/uk/client.crt",
      "keyFile": "~/.omp/remote-models/uk/client.key"
    }
  }
}
```

规则：

- `provider` 用户定义，全局唯一；禁止与内置 provider（`openai`、`anthropic`、`google`、`ollama` 等）冲突。
- Gemini provider 未显式命名时默认 `<provider>-gemini`。
- 同模型 id 在不同 remote 下通过 `provider/model` 区分。
- token 值不写 JSON，只用 `tokenFile`；证书/key 只在 `~/.omp/remote-models/`。
- `OMP_REMOTE_CONFIG` 仅作为测试/高级覆盖；日常从 `~/.omp/remote-models/remotes/` 发现。
- 文件变更由 watcher 自动应用：debounce → 解析/校验 → 原子替换；失败的变更整体回滚，旧配置继续服务。
- tokenFile/证书轮换通过重读文件并重注册 provider/重建代理生效；不是靠用户输入 reload。

## 4. 命令面

```text
/remote-models status [remote]
/remote-models connect <ssh-alias | user@host | https://host> [--provider <name>]
/remote-models login [remote] [provider]
/remote-models remove <remote>
/remote-models bridge pause|resume|status
```

- `status`：预览 remote、provider、endpoint、mTLS/证书/token、登录状态、模型数、bridge 状态。自动刷新模型目录。
- `connect`：
  - `ssh-alias` / `user@host`：走系统 `ssh`/`rsync`，自动继承 `~/.ssh/config` 的 HostName/User/Port/IdentityFile/ProxyJump；已 `ssh-copy-id` 的机器不需要再输入密码。自动安装/升级 relay server，rsync 上传，显示阶段进度；生成/更新 CA、server cert、client cert、tokens，写本地 remote 文件与 `/etc` 配置；安装后 health/mTLS/model 检查。
  - `https://host`：attach 已安装 server，只写本地配置并检查。
  - 首次 install 的限制：需要 `--server-config`（upstream/凭证/模型无法推断）；要求 Linux x86_64、systemd、openssl、`sudo -n`（passwordless sudo）；不安装可选 tools broker/fail2ban；新 remote 若没有 tools url/token，bridge 会保持 disabled 而不是假装常开。
  - 不再有 `--install`、`bootstrap` 或 `config` 命令。
  - 必须确认 SSH host key、sudo；密码只走受控 PTY 的系统 ssh 提示，不落盘/不进 argv；binary 校验 checksum/签名。
  - 不做“在 OMP 输入框收密码”；缺少 key 时优先提示用户先 ssh-copy-id，或走受控 PTY 回退。
- 决策：直接复用系统 `ssh`/`rsync`，不自己解析 SSH config；这样 `~/.ssh/config` 的 alias、IdentityFile、ProxyJump、Port 都自然生效，已配 key 后 connect 不再问密码。
- `login [remote] [provider]`：在指定 relay 上运行 `omp auth-broker login <provider>`；浏览器/VNC/device code 在 relay 完成；凭证只留 relay；成功后刷新该 remote 模型目录。不是本地 `/login`。
- 决策：v1 用 SSH 触发登录，复用现有管理面和 `auth-broker login --via` 的远端登录能力；mTLS admin 控制面留作后续，避免在公网 edge 增加高权限登录入口。
- `remove`：注销 provider、断开 bridge、删除本地 remote 状态文件；不删除 relay 侧数据。
- `bridge pause|resume|status`：常开 bridge 的本地急停/恢复/状态；不承担 connect 职责。

## 5. 连接流程

### 首次 connect

```text
SSH host key 确认
→ 检查远端 OS/架构/版本
→ rsync server binary + systemd + 配置模板
→ 生成/更新 CA、server cert、client cert、model/gemini/tools tokens
→ 安装/升级 relay service
→ health / mTLS / 模型目录检查
→ 写 ~/.omp/remote-models/remotes/<id>.json
```

### 实时应用（无 reload 命令）

所有变更都在产生它的操作里立即应用，不暴露 `/remote-models reload`：

- `connect` 写完 `remotes/<id>.json` 后立即启动/更新 TLS 代理、注册 provider、检查 health。
- `remove` 立即注销 provider、断开 bridge、删除本地状态。
- `login` 成功后立即刷新该 remote 的模型目录。
- 用户手动编辑 `remotes/*.json`、证书或 tokenFile 时，由文件 watcher debounce、校验、原子应用；失败保留旧配置并在 `status` 报错。
- 活动流保持旧配置，新请求走新配置；provider/model 集合变化时提示重选模型。
- extension 代码变更不属于实时应用，仍需重启 OMP。

## 6. Relay server

配置文件：`/etc/omp-remote/config.yaml`；secret env 文件 600。

- `server.listen`：loopback（开发）或 `0.0.0.0:443`（公网）。
- 公网必须 TLS + `clientCaPath` + `requireClientCert` + `auth.mode: mtls+bearer`。
- upstream：
  - `type: serve`：vLLM/LiteLLM/llama.cpp，健康检查、静态/动态模型目录。
  - `type: forward`：auth-gateway/Codex/OpenAI，token 注入、egress enforce + fail-closed。
  - `wire: gemini`：原生 `/v1beta/models*`、`:generateContent`、`:streamGenerateContent`，body 原样转发。
- 模型/edge token、tools token、upstream provider key 三套分离。
- `/healthz` 公共最小元数据；`/v1/models`、`/v1beta/models` 需要 edge 身份。
- 不记录 body/header/证书/token；不建 session DB；不装 agy。

## 7. Bridge

bridge 是 relay 侧 harness 调用本机执行的通道：

```text
relay edge WSS /v1/tools/bridge
  → loopback tool-broker
  → 本机 bridge（mTLS + tools token）
  → 本地 argv 执行
```

v1 决策：

- 默认常开：remote 创建后 `bridge.enabled: true`，`session_start` 自动连接。
- 每 remote 独立 tools token 与 mTLS（可复用设备证书，但 token 必须独立）；模型 token 不能打开 tools 路由。
- 结构化 argv；保留超时、输出上限、并发、审计、pause/resume。
- **permissive 执行**：v1 不启用静态命令 allowlist、路径禁止、人工确认等高摩擦策略；这是用户明确接受的风险。relay 被攻破时，本机在该用户权限下几乎等同远程 shell。
- 决策：所有 remote 默认常开；每个 remote 仍可用 `bridge.enabled: false` 或 `role: model` 单独关闭。未来由本地 classifier 收紧语义判断，而不是回到静态命令白名单。
- 本地审计记录 argv/cwd/exit/时长；不把输出/密钥回传 relay。
- 设计空间（现在不实现）：

```json
"bridge": {
  "enabled": true,
  "guard": {
    "classifier": {
      "mode": "off",              // off | monitor | enforce
      "endpoint": "<local-model-endpoint>",
      "timeoutMs": 2000,
      "failClosed": true
    }
  }
}
```

未来 classifier 在本地运行（例如本地 DeepSeek），只接收安全摘要（argv、相对 cwd、来源 remote/job id），返回 `allow|ask|deny`；只收紧，不能放宽 transport/token/资源上限；超时失败默认 deny。classifier 不把数据发往 relay。

### 7.1 多 session 与多进程

- 同一个 OMP 进程内（主 session、subagent、并行 session）共享一个 RemoteRuntime、一个 inventory watcher、一套 TLS 代理和一个 bridge；sessionStart/sessionShutdown 用引用计数，最后一个 session 才释放。
- 模型请求可以并行；edge 的 `requestsPerMinute`/`maxConcurrentStreams` 按 edge client token 计数，同一 token 的所有 session 共享额度。
- 独立 OMP 进程不共享进程内 bridge。tool-broker 目前只接受一个 active bridge：
  - 不同 bridgeId：第二个连接收到 `4429`，原 bridge 继续服务；
  - 相同 bridgeId：新连接 `4409` 替换旧连接，旧 in-flight job 失败。
- 因此一个 bridge identity 只应运行一个 OMP 进程；多进程工具执行需要后续的 shared local bridge daemon 或 broker 多 bridge 路由。

## 8. Provider / 模型

### 8.1 Provider 名与多段 model id

OMP 的选择器格式是 `provider/model`，解析时只按**第一个 `/`** 切分 provider，其余全部作为 model id。model id 本身可以继续包含 `/`；catalog 已有 `moonshotai/Kimi-K2.7-Code`、`openai/gpt-oss-120b` 等多段 id。

因此：

- `uk/openai-codex/GPT-6.2-sol` 是合法的：provider=`uk`，model id=`openai-codex/GPT-6.2-sol`。
- 不需要把远端模型 id 扁平化；保留上游原始 id，避免映射丢失。
- provider 名只需要在本地唯一，且不与内置 provider 冲突；`uk` 这种命名空间不会影响 model id 里的 `openai-codex`。
- 模型浏览器/搜索只把第一个 `/` 前的部分当 provider 查询；其余部分用于 model id 搜索。
- 需要避免的是：provider 名直接复用 `openai`/`anthropic` 等内置名；那是覆盖/歧义问题，不是多段 model id 问题。

决策：provider 名默认禁止内置名和跨 remote 重名；确需覆盖时必须显式 `--force-provider`。多段 model id 保留原样，不扁平化；`uk` 是 provider 命名空间，`openai-codex/GPT-6.2-sol` 是它下面的 model id。

- 模型注册、目录缓存、模型选择、角色、`disabledProviders` 复用 OMP 原生 provider 逻辑。
- extension 只负责 transport（TLS/mTLS）、edge token、bridge、connect/login/status，以及实时 apply/watcher。
- OpenAI 兼容 provider：`api: openai-completions`。
- Gemini 原生 provider：`api: google-generative-ai`，baseUrl 指向 `/v1beta`；不接 agy。
- 多 remote：每 remote 注册 provider；模型 id 相同也能通过 provider 前缀选择。

## 9. 安全不变量与接受的风险

不变量：

- 公网必须 mTLS + bearer；裸 bearer 公网配置拒绝。
- 模型 token、tools token、upstream provider key 不复用。
- upstream 凭证只在 relay；本机只有 edge token/mTLS 身份。
- forward egress 默认 enforce；Gemini/serve 可 monitor/off。
- 不记录 body；不建 relay session；不装 agy。
- tool bridge 独立 token；默认常开但可 pause/revoke。

明确接受的风险：

- relay 内存可见 prompt/response 明文（TLS 终止的固有边界）。
- bridge permissive 默认下，relay 被攻破等于本机远程 shell；v1 仅靠 mTLS/token、资源上限、审计和 pause，classifier 是后续防线。
- mTLS 证书身份未绑定 bearer client id；吊销靠 token + 证书轮换/CRL（后续）。

## 10. 测试方案

### 10.1 L0 配置与类型

- `packages/remote-models`：config schema、TLS/mTLS 规则、provider/upstream 校验、路径/查询/模型前缀、token 分离。
- `.omp/extensions/remote-models`：per-remote 文件解析、provider 名唯一/内置名拒绝、TLS 三件套、Gemini section、bridge 配置。
- `bun check` + 构建受影响二进制。

### 10.2 L1 server 单元/集成

- mTLS：无 client cert/错误 CA 握手失败；有效 cert + 错误 bearer 401；有效 cert + bearer 200。
- OpenAI/forward/serve：模型发现、SSE 透传、401/404/413/429、egress enforce/drift、upstream token 注入、客户端凭证剥离。
- Gemini：四路由白名单、`alt=sse`、`?key=` 拒绝、body 字节级透传、客户端 key 剥离、真实 key 注入、SSE 不缓冲。
- tools bridge：独立 tools token、模型 token 不能进 tools、单桥 409、帧缓存、关闭传播、broker token 注入。
- 日志：不得出现 body/Authorization/x-goog-api-key/证书；`/healthz` 最小元数据。

### 10.3 L2 client extension

- 多 remote：注册多个 provider、provider 名唯一、同名 model 在不同 provider 下可区分。
- 实时应用：connect/remove/login 和文件 watcher 新增/删除/改名 provider、重建 TLS 代理、重读 tokenFile；活动流不崩，新请求走新配置。
- bridge：默认自动连接、pause/resume、断线重连、单进程单 bridge、subagent 不重复连接。
- Gemini/OpenAI TLS proxy：CA 钉扎、客户端证书、代理失败 fail-closed。

### 10.4 L3 E2E

- fake Gemini mTLS：本机 OMP → mTLS edge → fake native Gemini → 本机 `bash whoami` → `yes, you're <user>`。
- tool bridge：mTLS edge → loopback broker token 注入 → 本机 `whoami` → WSS stdout/result 返回。
- 多 remote 切换：两个 fake remote，分别选择各自的 `provider/model`，模型请求路由正确。
- 不访问真实 Gemini/OpenAI/Codex。

### 10.5 L4 connect / login（mock）

- connect：mock SSH/rsync 目标，验证 host key 确认、阶段进度、binary 校验、systemd/配置/证书/token 写入、幂等升级、失败回滚。
- connect 续接已有 server：不重复安装，仅写本地配置并 health/mTLS/model 检查。
- SSH config：用临时 Host alias/IdentityFile/ProxyJump 验证系统 ssh/rsync 继承；ssh-copy-id 场景不再提示密码。
- login：mock auth-broker，验证 SSH 触发命令、device code/浏览器路径、状态刷新、凭证不出 relay；不触发真实 OAuth。
- 密码只验证进入受控 PTY，不进入 argv/日志/输入历史。

### 10.6 多 session / 多进程

- 同进程并发 sessionStart/Shutdown：只加载一次 inventory、一个 watcher、一个 bridge；最后一个 session 才释放。
- 两个 session 并发 exec、pause/resume、token 轮换、不同 remote/broker 的 bridge 隔离。
- 跨进程 broker：不同 bridgeId 4429、同 bridgeId 4409 的行为有测试记录。
- 并发模型发现/请求和共享 edge token 限额。

### 10.7 L5 安全验收

- 公网裸 bearer / 无 client cert 配置必须被 config + 启动双重拒绝。
- 模型 token 与 tools token 双向隔离；跨 remote 不复用。
- upstream 非 loopback http + bearer/inject 配置拒绝。
- 日志脱敏扫描：无 body/token/证书/真实地址。
- bridge 常开时 pause 能立即阻断新 job；审计只写元数据。
- classifier 未实现时 `mode=off`；未来 enforce 的 fail-closed/只收紧行为要有单测。
- 所有测试使用 fake credentials；真实 Gemini/Codex 请求需单独授权。

### 10.8 运行命令

```bash
bun test packages/remote-models
bun test .omp/extensions/remote-models
bun check --no-script -p packages/remote-models/tsconfig.json
bun check --no-script -p .omp/extensions/remote-models/tsconfig.json
bun run build  # packages/remote-models
```

## 11. 路线图

1. 配置目录 + 多 remote provider + 实时 apply/watcher。
2. connect 自动安装/升级 + 进度 + client cert/token 下发。
3. login 远端 auth-broker。
4. bridge 默认常开 + 实时连接/重连 + pause/审计；classifier 仅留接口。
5. 可选：mTLS admin login 控制面、多 relay 管理增强；多进程工具执行需要 shared local bridge daemon 或 broker 多 bridge 路由。

## 附录：历史验证里程碑

- 2026-12-10：P0/P1 客户端 extension、auth-broker/gateway、mock 闭环；P2 fake Codex → 本机 bash → `yes, i get wuji`。
- 2026-12-11：`packages/remote-models`、`.omp/extensions/remote-models` 落地；mTLS 强制、Gemini 原生 passthrough、工具桥 WSS mTLS。
- fake Gemini E2E：mTLS edge → native Gemini mock → 本机 `whoami` → `yes, you're wuji`。
- 工具桥 E2E：mTLS edge → broker token 注入 → 本机 `whoami` → `stdout: "wuji\n"`。
- 回归：remote-models 180 tests、extension 97 tests，类型检查/构建通过；详细历史设计见 git 中的旧版 `uk-relay.md`。

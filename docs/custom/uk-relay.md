# OMP Remote Models / UK Relay 方案（单一来源）

状态：Draft（v6）
日期：2026-12-11
定位：本文件是 Remote Models 的唯一设计口径；UK/relay 只是 `forward` 部署 profile。v1 只做 forward；serve/volc 只保留设计空间。文末保留历史验证里程碑。

v6 口径：Gemini 统一经 auth-gateway/pi-native；connect 生成全部远端配置，不再要求手写 `--server-config`；不做 SSH tunnel 数据面；WSS bridge 的掉线/重连纳入正式设计。

## 1. 目标与非目标

目标：

- 本机 OMP 通过一个 extension 使用多台 relay 上的远端模型。
- 模型 provider 名由用户定义，支持多 remote、多模型目录。
- relay 侧保留 provider 凭证；本机只持有 edge token 与 mTLS 身份。
- `connect` 自动接入远端（含首次安装），`login` 在 relay 上完成 provider 登录；配置与证书/token 变更由操作或 watcher 实时应用，不需要 reload 命令。
- bridge 默认常开，供未来 relay 侧 harness 调用本机执行；v1 按用户选择采用 permissive 策略，未来由本地 classifier 收紧。
- Gemini 与其他 provider 一样走 auth-gateway；本机不保留独立 Gemini provider。

非目标：

- 不接 agy/ACP，不在 relay 建会话库。
- 不在 remote-models 里做 OpenAI↔Gemini 翻译，也不保留 native Gemini `/v1beta` 作为本部署路径；Gemini 由 auth-gateway/pi-ai 处理。
- 不把 Codex OAuth 凭证复制到本机。
- SSH 只做 connect/bootstrap/管理，不承载模型数据面；不提供 SSH tunnel 降级模式。
- serve（vLLM/GPU/volc 生命周期）、Anthropic `/v1/messages` passthrough、云资源编排仅保留设计空间。
- 不要求用户手写远端 config；公网 DNS/防火墙/安全组是基础设施前置条件，不是 OMP config。

## 2. 拓扑

```text
本机 OMP
├─ .omp/extensions/remote-models
│  ├─ 每个 remote 一个用户命名 provider
│  ├─ pi-native 客户端（自定义 stream，保留 alias 与多 remote）
│  ├─ 每 remote 的 loopback TLS 代理（CA + mTLS）
│  ├─ bridge（默认常开，按 remote 独立）
│  └─ /remote-models status|connect|login|remove|bridge
│
└─ HTTPS/SSE 443 + mTLS + edge token
   └─ relay server
      ├─ forward upstream → auth-gateway → auth-broker → Codex/OpenAI/Gemini
      ├─ WSS /v1/tools/bridge → loopback tool-broker
      └─ future serve upstream → vLLM / LiteLLM / llama.cpp（v1 不启用）
```

- 模型请求：本机 extension → 本地 TLS 代理 → relay 的 `/v1/pi/stream`；流式响应走 SSE。
- 工具执行：本机 bridge → relay 的 WSS `/v1/tools/bridge`。
- auth-gateway、auth-broker、tools broker 都只监听 relay loopback，不直接暴露公网。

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
│  └─ tools.token         # 600
└─ ...
```

每个 remote 一个文件，由 `connect`/`remove` 管理；extension 扫描 `remotes/*.json`，用户不手维护数组。文件 600，目录 700。

示例：

```json
{
  "id": "uk",
  "provider": "uk",
  "baseUrl": "https://<relay-host>",
  "tokenFile": "~/.omp/remote-models/uk/model.token",
  "tls": {
    "caFile": "~/.omp/remote-models/uk/ca.pem",
    "certFile": "~/.omp/remote-models/uk/client.crt",
    "keyFile": "~/.omp/remote-models/uk/client.key"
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

- `provider` 用户定义，默认等于 remote id；可用 `connect --provider` 覆盖。全局唯一；禁止与内置 provider（`openai`、`anthropic`、`google`、`ollama` 等）冲突；确需覆盖内置名时必须显式 `--force-provider`。
- 同模型 id 在不同 remote 下通过 `provider/model` 区分。
- 模型 id 保留 auth-gateway 的 provider 前缀，例如 `google/gemini-...`、`openai-codex/GPT-6.2-sol`；本机选择器写成 `uk/google/gemini-...`。
- token 值不写 JSON，只用 `tokenFile`；证书/key 只在 `~/.omp/remote-models/`。
- 不再有 `gemini` section 或 `gemini.token`；Gemini 模型和其他模型一样由 gateway catalog 发现。
- `OMP_REMOTE_CONFIG` 仅作为测试/高级覆盖；日常从 `~/.omp/remote-models/remotes/` 发现。
- 文件变更由 watcher 自动应用：debounce → 解析/校验 → 原子替换；失败的变更整体回滚，旧配置继续服务。
- tokenFile/证书轮换通过重读文件并重注册 provider/重建代理生效；不是靠用户输入 reload。

v5 迁移：旧 remote 文件中的 `gemini` section 和 `gemini.token` 不再读取；`connect` 重写本地文件时移除。Gemini 通过 `login google` 写入 auth-broker，模型以 `uk/google/...` 出现。

## 4. 命令面

```text
/remote-models status [remote]
/remote-models connect <ssh-alias | user@host | https://host>
  [--provider <name>] [--force-provider]
  [--public-host <host-or-ip>]
  [--service-user <user>]
  [--bridge on|off]
  [--egress pin|monitor]     # 默认 monitor；pin 生成 enforce + failClosed
  [--dry-run]                # 只做 SSH/443/配置计划，不上传/安装/写本地
/remote-models login [remote] [provider]
/remote-models remove <remote>
/remote-models bridge pause|resume|status
```

- `status`：预览 remote、provider、endpoint、mTLS/证书/token、gateway 状态、模型数、bridge 状态。自动刷新模型目录。
- `connect`：
  - `ssh-alias` / `user@host`：走系统 `ssh`/`rsync`，自动继承 `~/.ssh/config` 的 HostName/User/Port/IdentityFile/ProxyJump；已 `ssh-copy-id` 的机器不需要再输入密码。自动安装/升级 relay server，rsync 上传，显示阶段进度；生成/更新 CA、server cert、client cert、tokens，写本地 remote 文件与 `/etc` 配置；安装后 health/mTLS/model 检查。
  - `https://host`：attach 已安装 server，只写本地配置并检查。
  - 首次 install 不再需要 `--server-config`：forward 的 upstream、模型发现、TLS、tokens、客户条目全部生成；如果 relay 上没有 auth-gateway/broker，connect 负责安装 loopback sidecar。
  - 首次 install 要求 Linux x86_64、systemd、openssl、`sudo -n`（passwordless sudo）、公网 443 可达；`tools broker` 随 bridge 默认安装。
  - 443 不可达即停止，不降级为 SSH tunnel。
  - 不再有 `--install`、`bootstrap` 或 `config` 命令。
  - 必须确认 SSH host key、sudo；密码只走受控 PTY 的系统 ssh 提示，不落盘/不进 argv；binary 校验 checksum/签名。
  - 不做“在 OMP 输入框收密码”；缺少 key 时优先提示用户先 ssh-copy-id，或走受控 PTY 回退。
- 决策：直接复用系统 `ssh`/`rsync`，不自己解析 SSH config；这样 `~/.ssh/config` 的 alias、IdentityFile、ProxyJump、Port 都自然生效，已配 key 后 connect 不再问密码。
- `login [remote] [provider]`：在指定 relay 上运行 `omp auth-broker login <provider>`；浏览器/VNC/device code 在 relay 完成；凭证只留 relay；成功后刷新该 remote 模型目录。不是本地 `/login`。Gemini 使用 `login google`，API key 存入 broker。
- 决策：v1 用 SSH 触发登录，复用现有管理面和 `auth-broker login --via` 的远端登录能力；mTLS admin 控制面留作后续，避免在公网 edge 增加高权限登录入口。
- `remove`：注销 provider、断开 bridge、删除本地 remote 状态文件；不删除 relay 侧数据（broker 凭据保留）。
- `bridge pause|resume|status`：常开 bridge 的本地急停/恢复/状态；不承担 connect 职责。

## 5. connect 全流程

### 5.1 前置条件

- SSH 目标可用：`ssh -G` 能解析出 HostName/User/Port/ProxyJump/IdentityFile，host key 已确认；
- 远端 Linux x86_64、systemd、`sudo -n`；
- 公网 443 在主机防火墙、云安全组、NAT 上可达；
- `publicHost` 可解析；域名可选，直接用公网 IP 时证书使用 IP SAN；
- 没有 SSH 数据面 tunnel；不可达就停止。

connect 只探测入站网络，不修改云安全组/DNS；主机防火墙默认只读探测，代改需要显式授权。SSH 永远只是控制面。

### 5.2 阶段

```text
S0 解析 SSH 与 publicHost
S1 远端预检
S2 公网 443 探测
S3 生成证书/配置/token
S4 检测或安装 sidecar
S5 上传并启动 edge
S6 smoke test
S7 写本地 remote
S8 login（后置，不属于 connect）
S9 再次 connect = 升级/attach
```

#### S0 解析 SSH 与 publicHost

- 用系统 `ssh -G` 读取 SSH 配置；确认 host key。
- `publicHost` 优先级：显式参数 → SSH HostName → 远端探测到的公网 IP。
- 内网地址不能作为公网入口；无法得到可达地址就停止。
- 不创建任何 SSH tunnel。

#### S1 远端预检

只检查，不修改：

- OS、架构、systemd、`sudo -n`、磁盘空间；
- 443 是否空闲（已有 edge 时属于预期占用）；
- 是否已有 `omp-remote`；
- 是否已有 auth-broker/auth-gateway；
- 是否已有 tools broker；
- 是否有可用于 sidecar 的 OMP 二进制；
- 远端出口 IP/AS（复用 gate/shared 的 probe 逻辑）。

结果决定：

- 已有 edge：升级/attach；
- 443 被其他服务占用：停止；
- 已有 gateway/broker：复用；
- 没有：标记为本次安装 sidecar。

#### S2 公网 443 探测

这里只测 TCP，不测 mTLS。首次安装时，远端用 sudo 临时监听 `0.0.0.0:443`，本地连接 `publicHost:443`，监听只活几秒。已有 `omp-remote` 时 443 已被占用，直接用现有 listener 做 TCP/health 探测，不再起临时监听。

```text
首次安装：远端临时监听 0.0.0.0:443 → 本地连接 publicHost:443
升级/attach：复用现有 443 listener → 本地连接 publicHost:443
```

失败就停，并报告具体层：

- 主机防火墙；
- 云安全组；
- NAT；
- DNS；
- 公网 IP 不对。

这个监听是一次性探针，不是服务模式，也不是 tunnel。

#### S3 生成材料

本地生成，用户不填 YAML：

- 复用或创建 CA；
- server cert，SAN 为 `publicHost`；
- 当前设备的 client cert/key；
- model token；
- tools token；
- gateway/broker token；
- device id、client id；
- 本地和远端 remote id。

生成的远端配置：

```yaml
version: 1

server:
  listen: 0.0.0.0:443
  tls:
    certPath: /etc/omp-remote/tls/server.crt
    keyPath: /etc/omp-remote/tls/server.key
    clientCaPath: /etc/omp-remote/tls/client-ca.pem
    requireClientCert: true
  auth:
    mode: mtls+bearer
    clients:
      - id: uk-laptop
        tokenEnv: OMP_REMOTE_CLIENT_TOKEN_UK
  limits:
    maxBodyBytes: 33554432
    maxConcurrentStreams: 8
    requestsPerMinute: 120
    upstreamTimeoutMs: 600000

upstreams:
  - id: gateway
    type: forward
    wire: pi-native
    baseUrl: http://127.0.0.1:8787
    auth:
      type: bearer
      tokenEnv: OMP_GATEWAY_TOKEN
    models:
      source: discover

tools:
  enabled: true                    # --bridge off 时整个 tools section 省略
  path: /v1/tools/bridge
  upstreamUrl: ws://127.0.0.1:8789/v1/tools/bridge
  clients:
    - id: uk-laptop
      tokenEnv: OMP_REMOTE_TOOLS_CLIENT_TOKEN_UK
  upstreamTokenEnv: OMP_REMOTE_TOOLS_BRIDGE_TOKEN
```

示例中的端口、设备 ID 和 env 名都是生成值，connect 会按实际设备替换；不是需要手工填写的配置项。

明确不生成：

- 静态模型列表；
- 远端 config 中的 provider 名称（provider 名只存在本地 `remotes/<id>.json`）；
- `GEMINI_API_KEY`；
- native Gemini `/v1beta`；
- serve/GPU/lifecycle；
- 任何需要人工填写的占位符。

文档示例中的 `<...>` 只表示示例值；生成的 config 不含占位符。

配置头标记：

```text
managed by /remote-models connect
```

#### S4 sidecar

forward 模式需要 loopback 上的：

- auth-broker；
- auth-gateway；
- tools broker（bridge 开启时）。

安装顺序：

```text
broker → gateway → tools broker
```

没有已有实例时：

- 上传/安装 OMP 二进制；
- 生成 systemd 单元；
- 生成 token 文件；
- 启动并检查 `/healthz`。

已有实例时：

- 读取已有 token；
- 只检查，不覆盖；
- 端口冲突则换一个 loopback 端口。

此时 broker 可以没有任何 provider 凭据，catalog 为空是合法状态。

bridge 默认开启；如果 tools broker 安装失败，edge 仍可安装，但 bridge 保持 disabled 并在 `status` 报 degraded，不假装在线。

#### S5 上传并启动 edge

通过 SSH/rsync：

- 上传 `omp-remote`；
- 上传生成的 config、env、systemd 单元；
- 安装到 `/etc/omp-remote` 和系统目录；
- 备份旧文件；
- `systemctl daemon-reload`；
- enable/start；
- 启动顺序：sidecar 先，edge 后。

#### S6 smoke test

##### edge smoke，必做

从本地走公网 443：

| 测试 | 期望 |
|---|---|
| TCP 443 | 可连接 |
| 不带客户端证书 | TLS 握手失败 |
| 带客户端证书、错误 token | 401 |
| 带正确证书 + token，`/v1/pi/models` | 200 |
| `/healthz` | 200 |
| gateway `/healthz` | 200 |
| tools broker | 健康 |

`/v1/pi/models` 为空是允许的；此时状态是 edge ready、catalog empty。

##### bridge smoke

- WSS TLS 握手成功；
- tools token 通过；
- 收到 `hello_ack`；
- 心跳正常；
- 断开连接后能自动重连。

##### 失败处理

- 恢复旧文件和旧服务；
- 不写本地 remote；
- 明确报出失败阶段；
- broker 中的凭据不清空。

#### S7 写本地 remote

只有 smoke 通过才写：

- baseUrl；
- tokenFile；
- CA/client cert/key；
- bridge 配置；
- provider 名称。

然后：

- 启动本地 TLS 代理；
- 注册 provider；
- watcher 开始监听；
- bridge 自动连接；
- 模型列表暂时为空。

#### S8 login

connect 不登录。

```text
/remote-models login <id> openai-codex
/remote-models login <id> google
```

执行：

```text
SSH 到 relay
→ omp auth-broker login <provider>
→ 凭据存 broker
→ gateway 刷新 catalog
→ edge 的 /v1/pi/models 更新
→ 本地 watcher 更新模型
```

Gemini 全部走 gateway/pi-native，不再有 native `/v1beta`。

#### S9 再次 connect

- 复用 CA、证书、token、broker 数据；
- 重新生成 managed config；
- 升级二进制；
- 重启服务；
- 再跑 smoke；
- 更新本地 remote。

不重做 login，不询问模型/GPU。

### 5.3 实时应用（无 reload 命令）

所有变更都在产生它的操作里立即应用，不暴露 `/remote-models reload`：

- `connect` 写完 `remotes/<id>.json` 后立即启动/更新 TLS 代理、注册 provider、检查 health；provider 名取 `--provider`，缺省为 remote id。
- `remove` 立即注销 provider、断开 bridge、删除本地状态。
- `login` 成功后立即刷新该 remote 的模型目录。
- 用户手动编辑 `remotes/*.json`、证书或 tokenFile 时，由文件 watcher debounce、校验、原子应用；失败保留旧配置并在 `status` 报错。
- 活动流保持旧配置，新请求走新配置；provider/model 集合变化时提示重选模型。
- extension 代码变更不属于实时应用，仍需重启 OMP。

## 6. Relay server

配置文件：`/etc/omp-remote/config.yaml`；secret env 文件 600。该文件由 `connect` 生成，标记为 managed，用户不手写。

- `server.listen`：生产只允许 `0.0.0.0:443`；loopback profile 仅用于测试/本地开发，不提供 connect tunnel 模式。
- 公网必须 TLS + `clientCaPath` + `requireClientCert` + `auth.mode: mtls+bearer`。
- northbound：
  - `/v1/pi/models`：模型目录，按 edge client 的 `allowModels` 过滤；
  - `/v1/pi/stream`：pi-native 请求/SSE 响应，校验模型后注入 gateway bearer；
  - `/v1/models`、`/v1/chat/completions` 可保留为兼容面，但本机 OMP 走 pi-native。
- upstream：
  - `type: forward`、`wire: pi-native`：指向 loopback auth-gateway；模型从 `/v1/pi/models` 发现；Gemini 以 `google/...` 出现在同一个 catalog。
  - `type: serve`：vLLM/LiteLLM/llama.cpp，健康检查、静态/动态模型目录；v1 不生成，connect 不询问。
  - native Gemini `wire: gemini` 不作为本部署路径；代码中如保留 adapter，仅用于其他部署/回归。
- 模型/edge token、tools token、gateway token、broker token 四套分离。
- `/healthz` 公共最小元数据；`/v1/pi/models`、`/v1/pi/stream` 需要 edge 身份。
- 不记录 body/header/证书/token；不建 session DB；不装 agy。
- egress：forward 默认 `enforce + failClosed`，复用 gate/shared 的 `ip-watch`/probe 逻辑；`allowed` 从 connect 预检的出口 IP/AS 生成。探测失败时以 `monitor` 安装并明确报告未 pin，不假装 enforce。
- 入站防火墙、云安全组、DNS 不由 gate/shared 管理；connect 只探测，不修改。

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

### 7.1 WSS 防掉连

```text
本机 bridge
  → wss://relay:443/v1/tools/bridge
     → edge：mTLS + tools token
        → loopback tools broker
```

WSS 是唯一长期连接。模型请求是 HTTPS/SSE，断了只影响当前请求；bridge 由下面的机制恢复。

#### 握手

1. TCP；
2. TLS + mTLS；
3. `Authorization: Bearer <tools token>`；
4. 客户端发 `hello`；
5. broker 回 `hello_ack`。

- `hello` 超时 8 秒；未收到 `hello_ack` 关闭 `4400`，可重连。
- 协议版本不匹配关闭 `4426`，永久失败。

#### 心跳

- broker 按 `heartbeatMs` 发 `ping`，客户端回 `pong`；任何收到的帧都算活着。
- broker：`3 × heartbeatMs` 没收到消息，关闭 `4408`。
- 客户端 watchdog：`3 × heartbeatMs` 没收到消息，关闭 `4000`；检查周期为 `heartbeatMs / 2`，限制在 1–10 秒。
- `heartbeatMs` 由 broker 在 `hello_ack` 下发，clamp 到 1 秒–5 分钟；本部署默认 20 秒，客户端侧 fallback 30 秒。
- 部署约束：`3 × heartbeatMs` 必须小于 edge 的 idle timeout（当前由 `upstreamTimeoutMs` 推导，最大 255 秒）；本部署 heartbeat 上限按 60 秒控制。

#### 重连

触发：

- TCP/TLS 断开；
- `1001`、`1006`、`1011`；
- `4000` 心跳超时；
- `4400` hello 超时；
- `4408` broker 心跳超时；
- edge/gateway 重启导致的断开。

退避：

```text
min = 1s
max = 30s
delay = min(max, min * 2^n)
jitter = delay * (0.8 ~ 1.2)
```

- 单个 timer、single-flight；
- 成功后 `reconnectAttempts = 0`；
- 多 session 共享同一个 bridge；
- pause 状态不重连；最后一个 session 释放后停止。

#### 永久错误，不重连

| 关闭码 | 含义 | 行为 |
|---|---|---|
| `1000` | 正常关闭 | 不重连 |
| `4401` | 未授权 tools token | blocked，重新配 token |
| `4403` | 禁止 | blocked |
| `4409` | 同 bridgeId 被新连接替换 | blocked，不抢回 |
| `4426` | 协议版本不匹配 | blocked |
| `4429` | broker 已有其他 active bridge | blocked，提示另一个进程占用 |

TLS 证书过期/不匹配也属于 blocked：重试不会修好，状态里直接报证书问题。

#### 断线时的在途任务

- 本地 bridge 杀掉还在跑的子进程；
- broker 把未完成任务标为 `bridge_disconnected`；
- 不自动重放任务。

原因：重放可能重复执行有副作用的命令；是否需要重试由调用方决定。未来支持 resume 需要 job id、幂等标记和结果缓存，v1 不做。

#### 状态

`/remote-models status` 至少显示：

```text
bridge:        online
bridge id:     ...
connected at:  ...
heartbeat:     20s
reconnects:    2
last error:    heartbeat timeout
active jobs:   1
token:         set
```

日志和审计只记录 bridge id、状态变化、关闭码、时间；不记录 token、证书内容、命令输出。

### 7.2 多 session 与多进程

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

- `uk/google/gemini-...` 是合法的：provider=`uk`，model id=`google/gemini-...`。
- `uk/openai-codex/GPT-6.2-sol` 是合法的：provider=`uk`，model id=`openai-codex/GPT-6.2-sol`。
- 不需要把远端模型 id 扁平化；保留 upstream 原始 id，避免映射丢失。
- provider 名只需要在本地唯一，且不与内置 provider 冲突；`uk` 这种命名空间不会影响 model id 里的 `google`/`openai-codex`。
- 模型浏览器/搜索只把第一个 `/` 前的部分当 provider 查询；其余部分用于 model id 搜索。
- 需要避免的是：provider 名直接复用 `openai`/`anthropic` 等内置名；那是覆盖/歧义问题，不是多段 model id 问题。

决策：provider 名默认禁止内置名和跨 remote 重名；确需覆盖时必须显式 `--force-provider`。多段 model id 保留原样，不扁平化。

### 8.2 为什么用自定义 pi-native stream

OMP 内置的 `transport: pi-native` 模型发现按 gateway 返回的 `provider` 字段过滤，适合“把某个内置 provider 整体改道到 gateway”，不适合多个 remote 的自定义 alias。因此：

- extension 为每个 remote 注册一个用户命名 provider；
- provider 使用自定义 `streamSimple` 调 relay 的 `/v1/pi/stream`，模型 id 保持 gateway-qualified；
- 模型目录通过 relay 的 `/v1/pi/models` 拉取，过滤后注册；
- 这样既保留 pi-native 的 lossless 字段，又保留多 remote alias。

未来如果 OMP 原生 pi-native 支持 alias-aware discovery，extension 可以进一步变薄。

### 8.3 模型面

- 模型注册、目录缓存、模型选择、角色、`disabledProviders` 复用 OMP 原生 provider 逻辑。
- extension 负责 transport（TLS/mTLS）、edge token、bridge、connect/login/status，以及实时 apply/watcher。
- pi-native 请求保留 thinking、cache marker、tool call、图片、tool choice 等字段；不经过 OpenAI 翻译。
- Gemini 模型由 gateway catalog 提供，例如 `google/gemini-...`；本机选择 `uk/google/gemini-...`。
- v1 不注册独立 Gemini provider，不生成 `gemini.token`。
- serve/GPU 模型不在 v1 范围内；未来 serve 若接入，需要单独定义 northbound 兼容性。

## 9. 安全不变量与接受的风险

不变量：

- 公网必须 mTLS + bearer；裸 bearer 公网配置拒绝。
- 模型 token、tools token、gateway token、broker token 不复用。
- upstream 凭证只在 relay；本机只有 edge token/mTLS 身份。
- Gemini API key 由 `login google` 存入 auth-broker；不进入 `/etc/omp-remote` 环境变量。
- forward egress 默认 enforce；复用 gate/shared 的 ip-watch/probe；入站网络不由 OMP 管理。
- 不做 SSH tunnel 数据面；SSH 只做控制面。
- 不记录 body；不建 relay session；不装 agy。
- tool bridge 独立 token；默认常开但可 pause/revoke。
- 远端 config 由 connect 生成，不接受手写占位符。

明确接受的风险：

- relay 内存可见 prompt/response 明文（TLS 终止的固有边界）。
- bridge permissive 默认下，relay 被攻破等于本机远程 shell；v1 仅靠 mTLS/token、资源上限、审计和 pause，classifier 是后续防线。
- mTLS 证书身份未绑定 bearer client id；吊销靠 token + 证书轮换/CRL（后续）。
- 云安全组/DNS/主机防火墙仍需人确保 443 可达；connect 不能替云平台开墙。

## 10. 测试方案

### 10.1 L0 配置与类型

- `packages/remote-models`：config schema、TLS/mTLS 规则、pi-native upstream、provider/upstream 校验、路径/查询/模型前缀、token 分离、tools 生成配置。
- `.omp/extensions/remote-models`：per-remote 文件解析、provider 名唯一/内置名拒绝、TLS 三件套、bridge 配置、无 gemini section。
- `bun check` + 构建受影响二进制。

### 10.2 L1 server 单元/集成

- mTLS：无 client cert/错误 CA 握手失败；有效 cert + 错误 bearer 401；有效 cert + bearer 200。
- pi-native：`/v1/pi/models` 过滤、`/v1/pi/stream` SSE 透传、model 校验、客户端凭证剥离、gateway bearer 注入。
- forward：gateway 404/413/429、egress enforce/drift、gateway token 注入、客户端凭证剥离。
- OpenAI-compatible 兼容面：如保留，测试模型发现与 SSE 透传。
- tools bridge：独立 tools token、模型 token 不能进 tools、单桥 409、帧缓存、关闭传播、broker token 注入。
- 日志：不得出现 body/Authorization/x-goog-api-key/证书；`/healthz` 最小元数据。
- native Gemini adapter 如保留，只做非部署路径回归，不属于 v1 验收。

### 10.3 L2 client extension

- 多 remote：注册多个 provider、provider 名唯一、同名 model 在不同 provider 下可区分。
- 实时应用：connect/remove/login 和文件 watcher 新增/删除/改名 provider、重建 TLS 代理、重读 tokenFile；活动流不崩，新请求走新配置。
- pi-native 自定义 stream：模型 id、thinking/cache 字段、SSE 错误传播、本地 alias 不泄漏到 gateway。
- bridge：默认自动连接、pause/resume、断线重连、心跳超时、single-flight、subagent 不重复连接。
- TLS proxy：CA 钉扎、客户端证书、代理失败 fail-closed。

### 10.4 L3 E2E

- fake pi-native gateway：本机 OMP → mTLS edge → fake gateway，验证模型目录、SSE 流和 tool call 字段往返。
- tool bridge：mTLS edge → loopback broker token 注入 → 本机 `whoami` → WSS stdout/result 返回。
- 多 remote 切换：两个 fake remote，分别选择各自的 `provider/model`，模型请求路由正确。
- 不访问真实 Gemini/OpenAI/Codex。

### 10.5 L4 connect / login（mock）

- connect：mock SSH/rsync 目标，验证 host key 确认、SSH 预检、443 TCP 探测、生成 config/证书/token、sidecar 检测、systemd 写入、幂等升级、失败回滚。
- connect 在没有 `serverConfigFile` 时生成完整 forward 配置；catalog 为空仍算安装成功。
- connect 续接已有 server：不重复安装，仅写本地配置并 health/mTLS/model 检查。
- 443 不可达：停止，明确报告主机/云/DNS 层，不写本地 remote。
- SSH config：用临时 Host alias/IdentityFile/ProxyJump 验证系统 ssh/rsync 继承；ssh-copy-id 场景不再提示密码。
- login：mock auth-broker，验证 SSH 触发命令、device code/浏览器路径、Google API key 登录、状态刷新、凭证不出 relay；不触发真实 OAuth。
- 密码只验证进入受控 PTY，不进入 argv/日志/输入历史。

### 10.6 WSS 长连与故障注入

- 模拟 broker 重启、edge 重启、网络断开、心跳丢失、`1006/1011/4000/4408`：自动退避重连。
- `4401/4403/4409/4426/4429` 和证书失败：标 blocked，不无限重连。
- 在途 job 断线：本地 kill、broker 标 `bridge_disconnected`、不自动重放。
- 多 session 共享 bridge；pause 后不重连；resume 后恢复。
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

## 11. 路线图与当前差距

1. 配置目录 + 多 remote provider + 实时 apply/watcher。
2. connect 生成全部配置 + 443 预检 + sidecar 自动安装/复用 + smoke；移除 `serverConfigFile` 要求。
3. login 远端 auth-broker；Gemini 改用 `login google`，删除 native `/v1beta` 部署路径。
4. bridge 默认常开 + WSS 心跳/退避/永久错误分类 + pause/审计；classifier 仅留接口。
5. 未来：serve/volc 生命周期、GPU 模型 recipe、alias-aware 原生 pi-native、mTLS admin 控制面、多进程 shared bridge daemon。

当前实现差距：

- server 已支持 `wire: pi-native`、`/v1/pi/models`、`/v1/pi/stream` 和空 catalog ready；native Gemini adapter 仍保留给旧部署/回归，不属于 v6 路径。
- extension 对 root-based remote 已走自定义 pi-native stream 和 `/v1/pi/models`；旧 `/v1` inventory 暂时保留 OpenAI 兼容回退，旧 `gemini` section 只用于迁移。
- `connect` 对 managed edge 做声明式全量重装：每次升级重新安装二进制/unit/config/env，完整重建 client env，并从现有 env 读取 gateway/tools token 后再写回；不再靠跳过 env 来“保留”状态，避免配置/凭据漂移。首次安装仍自动安装 loopback auth-broker/auth-gateway 与 tools broker，生成独立 tools token 和默认开启的本地 bridge。
- 装完仍用 health/mTLS smoke 验收；任一步失败回滚新增的 edge/sidecar/tools 状态。
- connect 的 relay HTTP 请求显式 `proxy: ""`，绕开 OMP 的 provider 代理；OMP 代理包装器已改为尊重这个显式直连选项。
- edge systemd 单元通过 `CAP_NET_BIND_SERVICE` 以非 root 服务用户绑定 443。
- connect CLI 已接线 `--egress pin|monitor` 与 `--dry-run`：pin 复用 relay 的 gate `egress.probeUrls`（无 gate config 时用文档默认的 cdn-cgi/trace）探测出口 IP，生成 enforce + failClosed 的 allowed；探测失败回退 monitor 并 warning。dry-run 执行 SSH/443/证书/配置计划，不上传、不安装、不启动、不写本地 remote；首次安装的临时 443 listener 跳过并报告，已有 listener 只做只读 TCP 探测。
- sidecar/tools 的升级与复用策略仍是最小实现：首次安装会安装，已有 edge 升级时复用现有文件；sidecar 冲突检测和精细回滚还需加强。
- bridge 已把 4429 归入 permanent；证书类错误首次 blocked，通用 TLS 握手错误连续 2 次后 blocked，网络 errno 仍按 transient 重连。
- 多进程仍只有一个 active bridge；彻底解决需要 shared bridge daemon 或 broker 多桥路由。

## 附录：历史验证里程碑

- 2026-12-10：P0/P1 客户端 extension、auth-broker/gateway、mock 闭环；P2 fake Codex → 本机 bash → `yes, i get wuji`。
- 2026-12-11：`packages/remote-models`、`.omp/extensions/remote-models` 落地；mTLS 强制、native Gemini passthrough、工具桥 WSS mTLS。
- fake Gemini E2E：mTLS edge → native Gemini mock → 本机 `whoami` → `yes, you're wuji`（历史路径，v6 起不作为部署路径）。
- 工具桥 E2E：mTLS edge → broker token 注入 → 本机 `whoami` → `stdout: "wuji\n"`。
- 2026-12-11（v6）：口径统一为 gateway/pi-native；connect 生成配置、443 预检、sidecar、WSS 防掉连纳入设计。
- 2026-12-11：real host-uk 通过 OMP 标准命令 `omp --mode json -p "/remote-models connect host-uk"` 完成首次安装；公网 443/mTLS、pi-native 空 catalog、tools broker 与 WSS bridge online 验证通过；模型 catalog 仍为 0，等待 relay 侧 login。
- 回归：remote-models 190 tests、extension 282 tests，类型检查/构建通过。

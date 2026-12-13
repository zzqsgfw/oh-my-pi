# OMP Remote Models / UK Relay 方案（单一来源）

状态：Draft（v7）
日期：2026-12-11
定位：本文件是 Remote Models 的唯一设计口径；UK/relay 只是 `forward` 部署 profile。v1 只做 forward；serve/volc 只保留设计空间。文末保留历史验证里程碑。

v7 口径：远端收敛为两个二进制——`omp-relay`（edge/tools + argv 胶水）与 `omp-auth`（broker/gateway/login，构建期 cherry-pick 的极简产物）。connect 写 install manifest，login 只读 manifest；迁移时删除 /opt 旧 OMP；四个服务用专用 HOME 隔离 store。v6 的 sidecar 复制、复用外来 OMP、login 路径探测作废。

v6 历史口径：Gemini 统一经 auth-gateway/pi-native；connect 生成全部远端配置；不做 SSH tunnel 数据面；WSS bridge 防掉连纳入正式设计。

## 0. 术语与命名

| 名字 | 位置 | 角色 |
|---|---|---|
| `omp` | 本机 | 本地 agent CLI，不变 |
| `/remote-models` | 本机 `.omp/extensions/remote-models` | 客户端扩展：provider、模型发现、mTLS 代理、bridge、connect/login/status |
| `omp-relay` | relay 主机 `/usr/local/bin/omp-relay` | 远端入口胶水层：443 TLS/mTLS edge、tools broker、把认证类 argv 转给 `omp-auth` |
| `omp-auth` | relay 主机 `/usr/local/bin/omp-auth` | 极简认证 CLI：auth-broker、auth-gateway、login |
| `omp-serve` | 未来 | GPU/模型生命周期 profile；配置型 serve upstream 不需要它 |

命名规则：

- 按角色命名，不按“本地 omp 的变体”命名。`omp-lite`/`omp-core` 会让人以为它是 agent 的裁剪版；`omp-auth` 这个角色只做认证。
- `omp-remote`、`omp-remote-sidecar`、`omp-remote-tools` 是旧名，只在迁移/历史章节出现。
- v1 的远端 profile 叫 `relay`；未来算力 profile 叫 `serve`，两者同族，认证能力共用 `omp-auth`。
- 会话 context 始终留在本机；relay 只看到模型请求与认证流量。

## 1. 目标与非目标

目标：

- 本机 OMP 通过一个 extension 使用多台 relay 上的远端模型。
- 模型 provider 名由用户定义，支持多 remote、多模型目录。
- relay 侧保留 provider 凭证；本机只持有 edge token 与 mTLS 身份。
- 远端二进制职责分离：`omp-relay` 不碰 provider 凭据，`omp-auth` 只做认证。
- `connect` 自动接入远端（含首次安装、升级、旧布局迁移）；`login` 只读 install manifest 触发登录；配置与证书/token 变更由操作或 watcher 实时应用。
- bridge 默认常开，供未来 relay 侧 harness 调用本机执行；v1 按用户选择采用 permissive 策略，未来由本地 classifier 收紧。
- Gemini 与其他 provider 一样走 auth-gateway；本机不保留独立 Gemini provider。
- serve upstream 是 `omp-relay` 的配置能力；只有 GPU/模型生命周期编排才引入未来的 `omp-serve` profile，复用 `omp-auth`。

非目标：

- 不接 agy/ACP，不在 relay 建会话库。
- 不在 remote-models 里做 OpenAI↔Gemini 翻译，也不保留 native Gemini `/v1beta` 作为本部署路径。
- 不把 Codex OAuth 凭证复制到本机。
- SSH 只做 connect/bootstrap/管理，不承载模型数据面；不提供 SSH tunnel 降级模式。
- v1 不实现 serve（vLLM/GPU/volc 生命周期）、Anthropic `/v1/messages` passthrough、云资源编排。
- 不要求用户手写远端 config；公网 DNS/防火墙/安全组是基础设施前置条件。
- 不把本地 agent 打进远端二进制；`omp-auth` 是构建期从认证业务代码抽出的极简产物。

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
├─ SSH（管理面）──▶ omp-relay login <provider> ──exec argv──▶ omp-auth login <provider>
│
└─ HTTPS/SSE 443 + mTLS + edge token ──▶ relay 主机
   ├─ omp-relay edge（443）
   │  ├─ forward upstream → loopback auth-gateway（8787）→ auth-broker（8788）→ Codex/OpenAI/Gemini
   │  ├─ WSS /v1/tools/bridge → loopback tools broker（8789）
   │  └─ future serve upstream → vLLM / LiteLLM / llama.cpp（v1 不启用）
   └─ omp-auth（broker/gateway/login，凭据只在这里）
```

- 模型请求：本机 extension → 本地 TLS 代理 → `omp-relay edge` 的 `/v1/pi/stream`；流式响应走 SSE。
- 工具执行：本机 bridge → `omp-relay edge` 的 WSS `/v1/tools/bridge` → loopback tools broker。
- 管理：SSH → `omp-relay login` → exec `omp-auth login`；两进程使用同一个服务 HOME，凭据写入 broker 的 store。
- auth-gateway、auth-broker、tools broker 只监听 relay loopback，不直接暴露公网。

## 3. 客户端配置、inventory 与 install manifest

### 3.1 客户端配置目录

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
  "ssh": { "alias": "host-uk" },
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
  },
  "install": {
    "schema": 2,
    "binaries": {
      "relay": "/usr/local/bin/omp-relay",
      "auth": "/usr/local/bin/omp-auth"
    },
    "login": { "command": ["/usr/local/bin/omp-relay", "login"] },
    "service": { "user": "root", "home": "/var/lib/omp-relay" },
    "services": {
      "edge": "omp-relay",
      "tools": "omp-relay-tools",
      "broker": "omp-relay-broker",
      "gateway": "omp-relay-gateway"
    },
    "ports": { "gateway": 8787, "broker": 8788, "tools": 8789 }
  }
}
```

规则：

- `provider` 用户定义，默认等于 remote id；可用 `connect --provider` 覆盖。全局唯一；禁止与内置 provider（`openai`、`anthropic`、`google`、`ollama` 等）冲突；确需覆盖内置名时必须显式 `--force-provider`。注意它是**本地模型命名空间**，不是 login 的 OAuth provider id。
- 同模型 id 在不同 remote 下通过 `provider/model` 区分。
- 模型 id 保留 auth-gateway 的 provider 前缀，例如 `google/gemini-...`、`openai-codex/GPT-6.2-sol`；本机选择器写成 `uk/google/gemini-...`。
- token 值不写 JSON，只用 `tokenFile`；证书/key 只在 `~/.omp/remote-models/`。
- 不再有 `gemini` section 或 `gemini.token`；Gemini 模型和其他模型一样由 gateway catalog 发现。
- `OMP_REMOTE_CONFIG` 仅作为测试/高级覆盖；日常从 `~/.omp/remote-models/remotes/` 发现。
- `ssh` 块（alias/host/user/port）是 login 的管理目标；`connect https://host` attach 模式不写 ssh，因此不能 login；需要 login 时用 SSH 目标 connect。
- 文件变更由 watcher 自动应用：debounce → 解析/校验 → 原子替换；失败的变更整体回滚，旧配置继续服务。
- tokenFile/证书轮换通过重读文件并重注册 provider/重建代理生效，不存在 reload 命令。

`install` 块是 connect 写入的本地缓存；远端 `/etc/omp-relay/install.json` 是权威来源。旧 inventory 没有该块时，login 先读远端 manifest；仍缺失才报错要求重跑 connect，不做路径探测。

v5 迁移：旧 remote 文件中的 `gemini` section 和 `gemini.token` 不再读取；当前 extension 会直接拒绝 `gemini` section，`connect` 重写本地文件时移除。Gemini 通过 `login google` 写入 auth-broker，模型以 `uk/google/...` 出现。

### 3.2 install manifest 与 login 解析

远端 manifest：`/etc/omp-relay/install.json`（0644，无 secret）：

```json
{
  "schema": 2,
  "profile": "relay",
  "remoteId": "uk",
  "binaries": {
    "relay": "/usr/local/bin/omp-relay",
    "auth": "/usr/local/bin/omp-auth"
  },
  "login": { "command": ["/usr/local/bin/omp-relay", "login"] },
  "service": { "user": "root", "home": "/var/lib/omp-relay" },
  "services": {
    "edge": "omp-relay",
    "tools": "omp-relay-tools",
    "broker": "omp-relay-broker",
    "gateway": "omp-relay-gateway"
  },
  "ports": { "gateway": 8787, "broker": 8788, "tools": 8789 },
  "legacyCleanup": {
    "removed": ["/opt/omp-uk", "/usr/local/bin/omp-remote*", "/etc/omp-remote"],
    "backup": "/var/lib/omp-relay/backup/legacy-<timestamp>"
  }
}
```

`service.user`/`service.home` 只做记录：现在服务、login、agy 统一用 SSH 登录用户（通常 root），HOME 固定 `/var/lib/omp-relay`；不再创建专用服务用户。

login 解析顺序，严格三级 + 报错，不猜：

1. 显式覆盖：`--remote-login <path>`（覆盖 relay 二进制，仍追加 `login <provider>`）；
2. 本地 inventory `install.login.command`；
3. 远端 `cat /etc/omp-relay/install.json`（一次 SSH）；
4. 报错 `remote has no install manifest; re-run /remote-models connect`。

## 4. 命令面

客户端：

```text
/remote-models status [remote]
/remote-models connect <ssh-alias | user@host | https://host>
  [--provider <name>] [--force-provider]
  [--public-host <host-or-ip>]
  [--service-user <user>]     # 逃生口；默认就是 SSH 登录用户（root），不建专用用户
  [--bridge on|off]
  [--egress pin|monitor]     # 默认 monitor；pin 生成 enforce + failClosed
  [--keep-legacy-omp]        # 跳过 /opt 旧 OMP 删除
  [--dry-run]                # 只做 SSH/443/配置/迁移计划，不上传/安装/写本地
/remote-models login [remote] [provider] [--remote-login <path>]
/remote-models remove <remote>
/remote-models bridge pause|resume|status
```

- `status`：预览 remote、provider、endpoint、mTLS/证书/token、gateway 状态、模型数、bridge 状态。自动刷新模型目录。
- `connect`：
  - `ssh-alias` / `user@host`：走系统 `ssh`/`rsync`，继承 `~/.ssh/config` 的 HostName/User/Port/IdentityFile/ProxyJump；已 `ssh-copy-id` 的机器不需要再输入密码。自动安装/升级远端二进制与服务，显示阶段进度；生成/更新 server CA、client CA、server cert、client cert、server 叶证书 pin、tokens，写本地 remote 与 `/etc/omp-relay` 配置；安装后 health/mTLS/model 检查。
  - `https://host`：attach 已安装 server，只写本地配置并检查。
  - 首次 install 不再需要 `--server-config`：forward 的 upstream、模型发现、TLS、tokens、客户条目全部生成；安装 `omp-relay` + `omp-auth`，不再复制 sidecar，不复用外来 OMP。
  - 首次 install 要求 Linux x86_64、systemd、openssl、`sudo -n`（passwordless sudo）、公网 443 可达；`tools broker` 随 bridge 默认安装。
  - 旧 `/opt` OMP 默认备份后删除；`--keep-legacy-omp` 可跳过；`--dry-run` 只报告。
  - 443 不可达即停止，不降级为 SSH tunnel。
  - 不再有 `--install`、`bootstrap` 或 `config` 命令。
  - 必须确认 SSH host key、sudo；密码只走受控 PTY 的系统 ssh 提示，不落盘/不进 argv；binary 校验 checksum/签名。
  - 不做“在 OMP 输入框收密码”；缺少 key 时优先提示用户先 ssh-copy-id，或走受控 PTY 回退。
- 决策：直接复用系统 `ssh`/`rsync`，不自己解析 SSH config；这样 `~/.ssh/config` 的 alias、IdentityFile、ProxyJump、Port 都自然生效。
- `login [remote] [provider]`：
  - 省略 provider：在 OMP TUI 用原生 selector 列出 `<remote>/<Provider Name>`（如 `host-uk/OpenAI (ChatGPT Plus/Pro subscription)`、`host-uk/Anthropic (Claude Pro/Max)`；多 remote 时同时列出 volc/Qwen 等）。选中后把 provider **id**（如 `openai-codex`/`anthropic`/`google`）交给 `<install.login.command> <id>`。
  - `remote.provider` 是本地模型命名空间（如 `host-uk`），**不是** OAuth provider id；login 不再把它当 provider。单 remote 仍支持 provider-first（`/remote-models login openai-codex`）；无 UI 时必须显式给 provider。
  - 选择器由本机 OMP 的 OAuth provider registry 生成；omp-auth 同版本时一致。relay 侧“logged in”徽标尚未查询，后续可由 `omp-auth status` 提供。
  - 本机只发起 SSH 管理命令：`<install.login.command> <provider> --control`，默认 `/usr/local/bin/omp-relay login <provider> --control`。
  - `omp-relay` 把 argv 透传给 `/usr/local/bin/omp-auth login <provider> --control`，并设置与 broker/gateway unit 相同的 `HOME`（默认 `/var/lib/omp-relay`）。
  - 两端用同一套登录 sheet：`omp-auth login --control` 把风险确认、授权 URL、进度、所有 prompt（含 `Type "yes"`、授权码/回调地址）作为 JSON 事件写 stdout；本地 extension 用 `ctx.ui.oauthLogin` 挂载与 `/login` 相同的 `LoginDialog`，答案按 prompt id 以 JSON 行写回 SSH stdin。不做任何 stdout 文本猜测，也不经 `remote-models-status` 代理。
  - 浏览器/VNC 只在 relay：本机 sheet 以 `openBrowser:false` 打开，不自动打开、也不展示本机打开入口；URL 只作文本供复制。relay 侧 `omp-relay login` 检测 VNC X display/桌面用户，注入临时 `xdg-open` shim，以桌面用户打开授权 URL。OAuth callback 全在 relay 完成。
  - login、broker、gateway 全部以同一个 SSH 用户（root）运行，共享 `HOME=/var/lib/omp-relay`；agy 安装/写入/推理都是同一身份，不需要跨用户 staging。connect 安装阶段会把 `/var/lib/omp-relay/.omp` 整棵状态树 chown 给当前 SSH 用户，顺带迁移旧的 `omp-relay` 专用用户状态。
  - 登录期间 Ctrl+C / Esc abort SSH 子进程；sheet 的取消会终止远端 login，不会卡 10 分钟。
  - 凭证只留 relay 的 broker store；成功后刷新该 remote 模型目录。
  - 不是本地 `/login`；Gemini 使用 `login google`，API key 存入 broker。
  - 不需要、也不允许探测远端 OMP 路径；manifest 缺失就报错。`--remote-login <path>` 只作为显式逃生口。
- 决策：v1 用 SSH 触发登录；`omp-relay` 是远端唯一管理入口，不把高权限登录入口暴露在公网 edge；mTLS admin 控制面留作后续。
- `remove`：注销 provider、断开 bridge、删除本地 remote 状态文件；不删除 relay 侧数据（broker 凭据保留）。
- `bridge pause|resume|status`：常开 bridge 的本地急停/恢复/状态；不承担 connect 职责。

## 5. connect 全流程

### 5.1 前置条件

- SSH 目标可用：`ssh -G` 能解析出 HostName/User/Port/ProxyJump/IdentityFile，host key 已确认；
- 远端 Linux x86_64、systemd、`sudo -n`；
- 公网 443 在主机防火墙、云安全组、NAT 上可达；
- `publicHost` 可解析；域名可选，直接用公网 IP 时证书使用 IP SAN；
- 没有 SSH 数据面 tunnel；不可达就停止。
- 大文件上传（约 100MB）在长 RTT/低 PMTU 链路上需要 BBR + `net.ipv4.tcp_mtu_probing=1`；connect 只检测/提示，不修改宿主机 sysctl。
- 不支持远端本地构建；connect 只上传预编译的 `omp-relay`、`omp-auth` 与 `pi_natives` addon。长链路实测 ~1.27MB/s（zstd 预压缩 + `scp -o Compression=no`），122MB 约 1.6 分钟。

connect 只探测入站网络，不修改云安全组/DNS；主机防火墙默认只读探测，代改需要显式授权。SSH 永远只是控制面。

### 5.2 阶段

```text
S0 解析 SSH 与 publicHost
S1 远端预检（二进制、端口、旧 /opt OMP）
S2 公网 443 探测
S3 生成证书/配置/token
S4 安装/升级远端二进制与服务（含 legacy 清理）
S5 上传配置并启动
S6 smoke test
S7 写本地 remote 与 install 缓存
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
- 443 的占用者：
  - 已是本 stack 的 `omp-relay.service`：升级/attach；
  - 是 v6 `omp-remote.service` 或 `/opt/omp-uk` 的 edge：属于预期占用，S2 只做只读 TCP 探测，S4 停用；
  - 其他进程：停止，不抢占；
- `/usr/local/bin/omp-relay`、`/usr/local/bin/omp-auth` 是否存在及版本；
- `omp-relay-broker`/`omp-relay-gateway`/`omp-relay-tools` 是否已在本 stack 运行；
- 8787/8788/8789 是否被占用，占用者是否是本 stack；
- 旧布局清单：
  - v6 三二进制、四 unit：`omp-remote.service`、`omp-sidecar-broker.service`、`omp-sidecar-gateway.service`、`omp-remote-tools.service`，二进制 `/usr/local/bin/omp-remote*`，配置 `/etc/omp-remote/`；
  - `/opt/omp-uk` 及 `ExecStart` 指向 `/opt/omp-uk/` 的 unit（典型 `omp-auth-gateway.service`、`omp-auth-broker.service`）；
- 远端出口 IP/AS（复用 gate/shared 的 probe 逻辑）。

结果决定：

- 已有本 stack：升级/attach；
- 旧 v6 三件套或 `/opt` 旧服务占用 443/端口：S4 备份后停用并迁移（`--keep-legacy-omp` 只保留 `/opt` 树与 unit，不阻止停用）；
- `/opt` 旧服务存在：默认备份并删除；`--keep-legacy-omp` 保留树与 unit（停止/禁用）；
- 8787/8788/8789 被其他进程占用：安装期自动选空闲端口；
- 其他进程占 443：停止。

不再寻找“可复用的 gateway/broker/OMP 二进制”，也不把 `/opt` OMP 当作依赖。

#### S2 公网 443 探测

这里只测 TCP，不测 mTLS。

- 全新安装（443 空闲）：远端用 sudo 临时监听 `0.0.0.0:443`，本地连接 `publicHost:443`，监听只活几秒。
- 已有 listener（本 stack、v6 `omp-remote` 或 `/opt` 旧 edge）：不再临时监听，直接对现有 443 做只读 TCP 探测；旧服务在 S4 停用。
- `--dry-run`：从不临时监听；有 listener 时只做只读 TCP 探测，没有 listener 时明确报告“dry-run 无法验证公网入站”。

```text
首次安装：远端临时监听 0.0.0.0:443 → 本地连接 publicHost:443
升级/attach/旧布局：复用现有 443 listener → 本地连接 publicHost:443（只读）
dry-run：只读探测或跳过，不监听
```

失败就停，并报告具体层：主机防火墙、云安全组、NAT、DNS、公网 IP 不对。

这个监听是一次性探针，不是服务模式，也不是 tunnel。

#### S3 生成材料

本地生成，用户不填 YAML：

- 复用或创建 server CA（`ca.pem`/`ca.key`），只作本地信任锚；
- 复用或创建独立的 client CA（`client-ca.pem`/`client-ca.key`），只把 client CA 上传为 relay 的 `clientCaPath`；
- server cert 由 server CA 签，SAN 为 `publicHost`；
- 当前设备的 client cert/key，由 client CA 签；
- server 叶证书 SHA-256 pin（`server.pin`）；
- model token；
- tools token；
- gateway/broker token；
- device id、client id；
- 本地和远端 remote id。

生成的远端配置（路径为 `/etc/omp-relay`）：

```yaml
version: 1

server:
  listen: 0.0.0.0:443
  tls:
    certPath: /etc/omp-relay/tls/server.crt
    keyPath: /etc/omp-relay/tls/server.key
    clientCaPath: /etc/omp-relay/tls/client-ca.pem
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

`config.yaml` 的 `tools:` 是 edge 的 WSS 入口与 client token；tools broker 自身的配置在 `/etc/omp-relay/tools.json`（bind、bridge token、heartbeat/超时），由 connect 同批生成，token 与 `upstreamTokenEnv` 一致。`--bridge off` 时两者都不生成，`omp-relay-tools` 不安装/不启动。

明确不生成：静态模型列表；远端 config 中的 provider 名称（provider 名只存在本地 `remotes/<id>.json`）；`GEMINI_API_KEY`；native Gemini `/v1beta`；serve/GPU/lifecycle；任何需要人工填写的占位符。

配置头标记：

```text
managed by /remote-models connect
```

#### S4 安装/升级远端二进制与服务

顺序必须是：**暂存新二进制 → 发现并备份旧布局 → 停用旧服务 → 移除旧布局 → 安装新二进制/新 unit → 启动**。
旧 `/opt` 的 `omp-auth-gateway.service`/`omp-auth-broker.service` 与新 unit 不再同名（新 unit 统一用 `omp-relay-*`），但仍须先停旧服务释放 443/端口。

1. **暂存新二进制**：`omp-relay`、`omp-auth` 经 rsync 上传到 staging，按 sha256 判断是否变化；不触碰现有服务。
2. **发现旧布局**（只读，以 `ExecStart` 实际路径为准，绝不按名字盲停）：
   - v6 三二进制、四 unit：`/usr/local/bin/omp-remote`、`omp-remote-sidecar`、`omp-remote-tools`；unit `omp-remote.service`、`omp-sidecar-broker.service`、`omp-sidecar-gateway.service`、`omp-remote-tools.service`；配置 `/etc/omp-remote/`；
   - `/opt/omp-uk` 及 `ExecStart` 指向 `/opt/omp-uk/` 的 unit（典型 `omp-auth-gateway.service`、`omp-auth-broker.service`）。
3. **备份**到 `/var/lib/omp-relay/backup/legacy-<timestamp>/`：v6 二进制、unit 文件、`/etc/omp-remote/`；`/opt/omp-uk` 整棵树、相关 unit 文件；每个 unit 的 `systemctl cat` 输出。
4. **停用旧服务**：停止并禁用所有旧 unit，`systemctl daemon-reload`。确认 443 与旧 unit 实际占用的端口已释放；标准 loopback 端口若被第三方进程占用不算失败，进入步骤 9 的选端口流程。备份失败或旧 unit 停不下来 → 中止安装、保留现场并报错。
5. **移除旧布局**：
   - 删除 v6 二进制 `/usr/local/bin/omp-remote*`、旧 unit 文件、`/etc/omp-remote/`；
   - 默认删除 `/opt/omp-uk` 与相关 unit；`--keep-legacy-omp` 只保留 `/opt` 树和 unit 文件（服务仍保持停止/禁用），不阻止端口释放；
   - 不删除任何凭据 store（`/root/.omp` 或其他用户的 `~/.omp`）。
6. **安装新二进制**：`omp-relay`、`omp-auth` → `/usr/local/bin/`（0755 root:root）。
7. **创建服务状态**：`/var/lib/omp-relay`（0700，属当前 SSH 用户）；四个 unit 设置 `Environment=HOME=/var/lib/omp-relay`、`StateDirectory=omp-relay`、`StateDirectoryMode=0700`，token 与 `agent.db` 落在 `/var/lib/omp-relay/.omp`。服务用户就是 SSH 登录用户（默认 root）；升级时不继承旧 manifest 的专用用户，`--service-user` 仅作显式覆盖。安装阶段对整个 `.omp` 递归 chown，迁移旧用户的遗留文件。
8. **生成 systemd unit**（显式 `User=`/`Group=`；非 root 服务用户绑定 443 时加 `AmbientCapabilities=CAP_NET_BIND_SERVICE` 与 `CapabilityBoundingSet=CAP_NET_BIND_SERVICE`）：

```text
omp-relay-broker.service    ExecStart=/usr/local/bin/omp-auth broker --bind=127.0.0.1:8788      EnvironmentFile=-/etc/omp-relay/auth.env
omp-relay-gateway.service   ExecStart=/usr/local/bin/omp-auth gateway --bind=127.0.0.1:8787     EnvironmentFile=-/etc/omp-relay/auth.env
omp-relay-tools.service     ExecStart=/usr/local/bin/omp-relay tools --config /etc/omp-relay/tools.json   EnvironmentFile=-/etc/omp-relay/tools.env
omp-relay.service           ExecStart=/usr/local/bin/omp-relay edge --config /etc/omp-relay/config.yaml    EnvironmentFile=/etc/omp-relay/edge.env
```

env 文件由 connect 生成，0600：`auth.env` 提供 gateway→broker 的 URL/token；`edge.env` 提供 edge client token、gateway token、tools 上游 token；`tools.env` 提供 tools broker token。`--bridge off` 时没有 tools unit、`tools.env` 和 config 的 `tools:` 段。

健康检查：broker 用 `/v1/healthz`（bearer），gateway/tools 用 `/healthz`；edge 的 tools client token（本地 bridge→edge）与 edge→tools upstream bridge token 必须不同。

9. **端口**：首次安装优先 8787/8788/8789；被第三方占用时自动选空闲 loopback 端口，写入 config 与 unit，最终端口在 S7 写入 manifest。升级沿用 manifest 端口；若升级时该端口被占，健康检查失败并报错，不静默迁移。
10. **不复制 sidecar、不复用外来 OMP**：`omp-auth` 是远程唯一的认证实现，`omp-relay` 不含凭据逻辑。

此时 broker 可以没有任何 provider 凭据，catalog 为空是合法状态。

bridge 默认开启；如果 tools broker 安装失败，edge 仍可安装，但 bridge 保持 disabled 并在 `status` 报 degraded，不假装在线。

#### S5 上传配置并启动

通过 SSH/rsync：

- 上传生成的 config、tools 配置、auth env、client env、TLS 文件；unit 已在 S4 安装；
- 安装到 `/etc/omp-relay` 和系统目录；
- 备份旧文件；
- `systemctl daemon-reload`；
- enable/start；
- 启动顺序：`omp-relay-broker` → `omp-relay-gateway` → `omp-relay-tools`（仅 bridge on）→ `omp-relay`。

#### S6 smoke test

##### edge smoke，必做

本机走公网 443；gateway/broker/tools 的 `/healthz` 由 connect 通过 SSH 在 relay 本机执行（它们只监听 loopback）：

| 测试 | 执行位置 | 期望 |
|---|---|---|
| TCP 443 | 本机 → publicHost | 可连接 |
| 不带客户端证书 | 本机 → 443 | TLS 握手失败 |
| 带客户端证书、错误 token | 本机 → 443 | 401 |
| 带正确证书 + token，`/v1/pi/models` | 本机 → 443 | 200 |
| `/healthz` | 本机 → 443 | 200 |
| `omp-relay-gateway` `/healthz` | SSH → 127.0.0.1:8787 | 200 |
| `omp-relay-broker` `/healthz` | SSH → 127.0.0.1:8788 | 200 |
| `omp-relay-tools` 健康（仅 bridge on） | SSH → 127.0.0.1:8789 | 健康 |

`/v1/pi/models` 为空是允许的；此时状态是 edge ready、catalog empty。

##### bridge smoke（仅 bridge on）

- 使用**临时本地配置**（新证书 + tools token）连接一次 WSS；成功后才写正式 remote 配置（S7）。
- WSS TLS 握手成功；
- tools token 通过；
- 收到 `hello_ack`；
- 心跳正常；
- 断开连接后能自动重连。

##### 失败处理

- 停止新 unit；
- 恢复备份的 v6 / `/opt` unit 与二进制（如已删除），`daemon-reload`，重新 enable/start 旧服务；
- 不写远端 manifest、不写本地 remote；
- 明确报出失败阶段与备份路径；
- 若旧服务恢复失败，保留备份并输出人工恢复命令；
- broker 中的凭据不清空。

#### S7 写本地 remote 与 install 缓存

只有 smoke 通过才写：

- 远端 `/etc/omp-relay/install.json`（含 legacyCleanup 与最终端口）；
- 本地 remote：baseUrl；
- tokenFile；
- server CA/client CA/client cert/key；
- server 叶证书 pin；
- bridge 配置；
- provider 名称；
- `install` 块（binaries/login/services/ports）。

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
本机 SSH → <install.login.command> <provider>
        → /usr/local/bin/omp-relay login <provider>
        → exec /usr/local/bin/omp-auth login <provider>，HOME=/var/lib/omp-relay
        → 与 SSH 用户同一身份执行（默认 root），不再 sudo 切用户
        → 凭据存 broker store
        → gateway 刷新 catalog
        → edge 的 /v1/pi/models 更新
        → 本地 watcher 更新模型
```

- manifest 缺失：报错要求重跑 connect，不探测远端 OMP 路径。
- Gemini 全部走 gateway/pi-native，不再有 native `/v1beta`。

#### S9 再次 connect

- 复用 server CA、client CA、证书、client token 与 broker 数据；
- 从现有 `/etc/omp-relay` env 文件读取并保留 gateway/tools token，声明式重建 env，避免凭据漂移；
- 按 sha256 只上传变化的二进制；
- 重新生成 managed config 与 unit（声明式）；
- v6 `omp-remote*` / `/opt` 旧布局清理幂等执行（已不存在则跳过）；
- 按 manifest 停/起四个 unit；
- 再跑 smoke；
- 只有 smoke 通过才更新远端 manifest、本地 remote 与 install 缓存。

不重做 login，不询问模型/GPU。

### 5.3 实时应用（无 reload 命令）

所有变更都在产生它的操作里立即应用：

- `connect` 写完后立即启动/更新 TLS 代理、注册 provider、检查 health；provider 名取 `--provider`，缺省为 remote id。
- `remove` 立即注销 provider、断开 bridge、删除本地状态。
- `login` 成功后立即刷新该 remote 的模型目录。
- 用户手动编辑 `remotes/*.json`、证书或 tokenFile 时，由文件 watcher debounce、校验、原子应用；失败保留旧配置并在 `status` 报错。
- 活动流保持旧配置，新请求走新配置；provider/model 集合变化时提示重选模型。
- extension 代码变更仍需重启 OMP。

## 6. 远端二进制与服务

### 6.1 角色与路径

```text
/usr/local/bin/omp-relay             # 0755 root:root
/usr/local/bin/omp-auth              # 0755 root:root
/etc/omp-relay/{config.yaml,tls/,tools.json,auth.env,edge.env,tools.env,client-*.env,install.json}
/var/lib/omp-relay/.omp/...          # 服务 HOME 下的 token 与 agent.db
/etc/systemd/system/omp-relay.service
/etc/systemd/system/omp-relay-tools.service
/etc/systemd/system/omp-relay-broker.service
/etc/systemd/system/omp-relay-gateway.service
```

职责：

- `omp-relay edge`：TLS/mTLS、bearer 校验、pi-native 转发、WSS tools bridge 入口；不含 provider 凭据逻辑。
- `omp-relay tools`：loopback tools broker。
- `omp-relay login|auth`：固定路径 exec `omp-auth`，透传 argv；不经过 shell。
- `omp-auth broker|gateway|login`：凭据库、凭据代理、OAuth 登录；只监听 loopback（login 是短命进程）。

### 6.2 命令与 argv 透传

```text
omp-relay edge --config /etc/omp-relay/config.yaml
omp-relay tools --config /etc/omp-relay/tools.json
omp-relay login <provider> [--control]  # exec /usr/local/bin/omp-auth login <provider> [--control]
omp-relay auth broker|gateway|login [args...]   # 只透传这三个子命令

omp-auth broker [--bind=127.0.0.1:8788]
omp-auth gateway [--bind=127.0.0.1:8787]
omp-auth login <provider> [--control]
```

argv 透传规则：

- 固定二进制路径（默认 `/usr/local/bin/omp-auth`，可由配置或 `OMP_AUTH_BIN` 覆盖）；
- 不经过 shell；直接 `execve`（不可用时 spawn + 继承 stdio），透传退出码与信号；
- 透传前设置与 broker/gateway unit 相同的 `HOME`（默认 `/var/lib/omp-relay`），保证 login 写入的凭据 store 就是 broker 读取的 store；
- 只透传 `broker`/`gateway`/`login`；其他 omp-auth 子命令（import/migrate/status 等）拒绝执行；`edge`/`tools` 由 `omp-relay` 自己实现。
- `login --control`：JSON-lines 控制通道。`--control` 可在 provider 前或后；不带它时保持原终端登录。
- 服务用户固定为 SSH 登录用户（默认 root）；不读取旧 manifest 的专用用户，不再 `sudo -u`。`HOME` 仍从 manifest 取，默认 `/var/lib/omp-relay`。

### 6.2.1 登录控制协议（`--control`）

- 传输：现有 SSH stdin/stdout；stdout 每行一个 JSON 对象，绝不混入人类文本；stderr 仅诊断。
- 版本：`v: 1`。
- 事件（relay → local）：`progress {message}`、`auth {url, launchUrl?, instructions?}`、`prompt {id, message, placeholder?, secret?, risk?, manualCode?}`、`result {identity}`、`error {message}`。
- 答案（local → relay）：`answer {id, value}`；未知/重复 id 忽略并只写 stderr 诊断。
- `risk: true` 对应 provider 的登录风险门，只有 `value` 为 `"yes"` 才继续；`secret` 由本地输入框掩码。
- stdin 关闭 = 取消：挂起 prompt 立即 reject，provider 流程收到 abort。
- 旧端不识别 `--control` 时会在 stdout 输出人类文本并以非零退出；本地报错提示 relay 需要升级，不做文本猜测。

### 6.3 omp-auth 的构建：构建期 cherry-pick

业务代码仍留在原 package，不复制一份长期源码。构建流水线：

1. 种子清单（显式列出）：
   - `packages/coding-agent/src/cli/auth-broker-cli.ts`
   - `packages/coding-agent/src/cli/auth-gateway-cli.ts`
   - `packages/coding-agent/src/cli/oauth-terminal.ts`
   - `packages/coding-agent/src/cli/token-file.ts`
   - `packages/coding-agent/src/cli/shutdown-signal.ts`
   - `packages/coding-agent/src/session/auth-broker-config.ts`（如被 login/broker 依赖）
   - `packages/ai/src/auth-broker/*`、`packages/ai/src/auth-gateway/*`（服务端实现）
2. 编译：`bun build --compile --target=bun-linux-x64 --outfile build/omp-auth --metafile=build/omp-auth.meta.json`。
3. 闭包审计（警告模式）：读取 metafile，报告 agent 模块（当前 585 个：tools/session/modes/sdk/main）。
   当前接受该结果：v1 直接复用 coding-agent 的 auth CLI，不修改 upstream。
   `--strict` 保留给未来 lite 化/CI 强制。
4. `packages/remote-models/package.json` 不增加对 `@oh-my-pi/pi-coding-agent` 的依赖；入口 `src/auth/index.ts` 只做 argv 解析与调用。
5. relay/auth 的 `build.json` 记录各自 Bun metafile 的仓库内输入文件 sha256；connect
   按内容 hash 检测 stale（未提交改动也算），只把 stale target 传给
   `build:local --targets ...`。
6. 原生 addon：`omp-auth` 当前需要 `pi_natives`；`build:local` 把它构建到
   `packages/remote-models/build/native/` 并复制到 `build/`，connect 只从该目录上传；
   运行时放在服务 HOME 的 `~/.omp/natives/<pi-natives 版本>/`。

action 级拆分/DI 化（`runBrokerServe` 等）已推迟：它需要修改 coding-agent upstream，
与“贴近上游、能不动就不动”的约束冲突。当前接受包含 agent config 子图的 142MB 二进制；
若未来放弃该约束，再回到闭包 0 违规的目标。

风险与验证门：

- login 依赖 OAuth provider registry 与 SQLite store；已实测 broker/gateway/login 可运行；
- `pi_natives` addon 必须在部署时随二进制安装，否则 `--help` 即失败；
- 闭包审计为警告；`--strict` 可在未来 CI 强制；
- 本地 omp 与 omp-auth 共享源码；改一处两边同时生效，不存在两份业务实现。

### 6.4 复用原则

| 命令 | 调用的实现 | 位置 |
|---|---|---|
| `omp-relay edge` | `runRemoteServer` | `packages/remote-models/src/relay` |
| `omp-relay tools` | `runToolsBroker` | `packages/remote-models/src/adapters/tools-broker` |
| `omp-auth broker` | `runAuthBrokerCommand({action:"serve"})` | `packages/coding-agent/src/cli/auth-broker-cli.ts` |
| `omp-auth gateway` | `runAuthGatewayCommand({action:"serve"})` | `packages/coding-agent/src/cli/auth-gateway-cli.ts` |
| `omp-auth login` | `runAuthBrokerCommand({action:"login"})` | 同上 |
| 本地 `omp auth-broker ...` | 同一批函数 | 同上 |

- 入口只做 argv 映射；业务逻辑只在 core。
- 同一行为只实现一次：本地 `omp` 与远端 `omp-auth` 调同一函数。
- 测试集中在 core runner；入口测试只验证分发。
- 不复制 sidecar；不写第二套 broker/gateway/login。
- 表中 runner 是当前导出接口；action 级拆分已按上游约束推迟（见 §6.3）。

### 6.5 未来 serve profile

- serve upstream（`type: serve`，指向 relay 主机上的 vLLM/LiteLLM/llama.cpp）是 edge 的配置能力：同一 `omp-relay` 换 config，不新增二进制。northbound 兼容性需单独定义。
- serve 若升级为 GPU/模型生命周期编排（启停、调度），新增 `omp-serve` profile 二进制/unit，复用 `omp-auth` 的 broker/gateway/login，只新增 serve 控制器。
- 命名保持 `omp-relay` / `omp-serve` 同族；v1 不实现。

## 7. Relay server（edge）

配置文件：`/etc/omp-relay/config.yaml`；secret env 文件 600。该文件由 `connect` 生成，标记为 managed，用户不手写。

- `server.listen`：生产只允许 `0.0.0.0:443`；loopback profile 仅用于测试/本地开发，不提供 connect tunnel 模式。
- 公网必须 TLS + `clientCaPath` + `requireClientCert` + `auth.mode: mtls+bearer`；client CA 与签 server 证书的 server CA 分离，两个私钥都不上传。
- northbound：
  - `/v1/pi/models`：模型目录，按 edge client 的 `allowModels` 过滤；
  - `/v1/pi/stream`：pi-native 请求/SSE 响应，校验模型后注入 gateway bearer；
  - OpenAI 面（`/v1/models`、`/v1/chat/completions`）已删除，北向只保留 pi-native。
- upstream：
  - `type: forward`、`wire: pi-native`：指向 loopback auth-gateway；模型从 `/v1/pi/models` 发现；Gemini 以 `google/...` 出现在同一个 catalog。
  - `type: serve`：vLLM/LiteLLM/llama.cpp；v1 不生成，connect 不询问。
  - native Gemini `wire: gemini` / `gemini.ts` 已删除；Gemini 只经 gateway/pi-native。
- 模型/edge token、tools token、gateway token、broker token 四套分离。
- `/healthz` 公共最小元数据；`/v1/pi/models`、`/v1/pi/stream` 需要 edge 身份。
- 不记录 body/header/证书/token；不建 session DB；不装 agy。
- egress：connect 生成的 config 默认 `monitor`；`--egress pin` 才生成 `enforce + failClosed`，复用 gate/shared 的 `ip-watch`/probe 逻辑，`allowed` 从预检的出口 IP/AS 生成。手写 config 未显式声明 egress 时，schema 的安全默认是 `enforce + failClosed`。探测失败时以 `monitor` 安装并明确报告未 pin，不假装 enforce。
- 入站防火墙、云安全组、DNS 不由 gate/shared 管理；connect 只探测，不修改。
- `omp-relay` 的 443 进程只包含 edge/tools 逻辑与 argv 胶水，不包含 provider 凭据逻辑。默认 root 服务无需 capability；只有显式 `--service-user` 非 root 时 edge unit 才加 `AmbientCapabilities=CAP_NET_BIND_SERVICE`。

### 7.1 模型请求的运行时状态流（实测）

2026-12-12 host-uk / `host-uk/google/gemini-4-hydrogen` 实测链路：

```text
本机 inventory（provider host-uk，install manifest，server CA/client cert/pin，model token）
  → 模型目录 75 cached
  → 选择 host-uk/google/gemini-4-hydrogen
  → 本机 TLS proxy 127.0.0.1:44385（server CA + 叶证书 pin/client cert，edge bearer；upstream fetch proxy:""）
  → HTTPS /v1/pi/models、/v1/pi/stream（mTLS + bearer）
  → omp-relay edge：pi.models 200；pi.stream 200，upstream=gateway，model=google/gemini-4-hydrogen
  → omp-auth gateway 127.0.0.1:8787：解析 model/provider，从 broker 取 provider key
  → omp-auth broker 127.0.0.1:8788：credential vault；记录 usage
  → Google Generative AI
  ← SSE 原路返回：gateway → edge → 本机 proxy → OMP provider
```

实测证据：

| 观测 | 值 |
|---|---|
| 本机 catalog | 75 cached |
| 本机 TLS proxy | 2 requests / 0 failures（目录刷新） |
| edge `pi.models` | 2 × 200 |
| edge `pi.stream` | 2 × 200，model `google/gemini-4-hydrogen`，≈3.7s |
| broker | google/api_key；usage 1 条；key 不出 relay |

约束与注意：

- 本机 TLS proxy 的 upstream fetch 必须 `proxy: ""`；否则 OMP 的 `PI_PROXY`/gate 会劫走 relay 的 mTLS 流量，表现为 `upstream request failed`。
- 模型链路与 tools bridge 独立；多个本地 OMP 进程会争唯一 bridge，非持有者收到 `tools.bridge.busy 409`（见 §8.2）。
- provider key 只在 relay broker；本机只有 edge token/mTLS；会话 context 不写 relay（见 §10）。

### 7.2 Provider metadata 回传与 /trace

目标：relay 把 **provider 身份、权威 usage、服务端 timing/status** 回传给本地 `/trace`；完整 prompt/response/context 仍然只存在于本机主机，relay 不落盘、不默认记录。

#### 边界

- **channel / 公共 API**：`packages/remote-models/src/relay`。edge 提供 `GET /v1/provider-events`（mTLS + edge model token），只发 metadata SSE。
- **gateway**：`packages/ai/src/auth-gateway` 只增加很窄的 `ProviderMetadataSink`；不新增公共 SSE/HTTP 通道，不存 body。
- **gateway → edge**：loopback-only `POST /internal/provider-events`（固定 127.0.0.1:8790），bearer 使用单独的 `OMP_PROVIDER_EVENTS_TOKEN`；gateway 读 `OMP_PROVIDER_EVENTS_URL`，edge 读 `OMP_PROVIDER_EVENTS_PORT`。connect 生成/保留该 token，写入 `auth.env` 与 `edge.env`。
- **本地**：`.omp/extensions/remote-models` 订阅事件，按 `clientRequestId` 写本地 sidecar；**不写 session JSONL、不写 relay**。
- **/trace**：`packages/stats` 读取本地 sidecar，把 provider 注解合并到 model span / drawer。

#### 事件关联

本地 `streamPiNative` 每次模型调用生成 `x-omp-client-request-id`，写入 `AssistantMessage.clientRequestId`。edge 透传，gateway 在 metadata 事件中原样带回。请求正文不进入事件。

#### 事件 v1（只允许 metadata）

```ts
interface ProviderMetadataEventV1 {
  v: 1;
  event: "request.start" | "request.end";
  eventId: string;
  clientRequestId: string;
  relayRequestId: string;
  provider: string;
  model: string;
  clientId?: string;
  account?: {
    email?: string;
    accountId?: string;
    orgId?: string;
    credentialId?: number;
  };
  startedAt?: number;
  endedAt?: number;
  ttftMs?: number;
  durationMs?: number;
  status?: number;
  stopReason?: string;
  errorClass?: string;
  errorCode?: string;
  providerRequestId?: string;
  usage?: {
    input: number; output: number; cacheRead: number; cacheWrite: number;
    totalTokens: number; costUsd?: number;
  };
  requestBytes?: number;
  responseBytes?: number;
}
```

禁止字段：`prompt`、`response`、`content`、`messages`、`toolArgs`、`toolResult`、Authorization、refresh token、DPoP key。schema 校验拒绝这些字段。

低频账号快照走同一通道：gateway 每 5 分钟用 `storage.usage.reports({ background: true })` 生成，本地 extension 收到后把 `provider` 覆盖为 remote id（如 `host-uk`），写入本地 `provider-events/usage/*.json`；stats 的 **Window utilization** 读取并合并这些行。snapshot 只含账号身份、窗口、usedFraction/status，不含 raw/notes/body。

```ts
interface ProviderUsageSnapshotV1 {
  v: 1;
  event: "usage.snapshot";
  provider: string;
  fetchedAt: number;
  account: { email?: string; accountId?: string; orgId?: string };
  limits: Array<{
    id: string; label: string; window?: { id: string; label: string; resetsAt?: number };
    usedFraction?: number; status?: "ok" | "warning" | "exhausted" | "unknown";
  }>;
}
```

#### 失败/背压

- edge 事件总线只在内存；每 subscriber 有界队列，满则丢最旧并记 `provider.events.dropped`。
- 本地断线不重放历史；metadata 是 advisory，不是业务数据。
- v1 是单租户假设：事件不带 `clientId` 时向所有已认证订阅者广播，多设备/多 token 会共享账号与用量元数据；暂不做按客户端隔离。
- edge 停止时先 abort SSE 连接再 `server.stop()`，避免长连接阻塞重启。
- gateway sink 失败只丢弃事件，不影响请求。
- 不新增 relay 持久化文件或数据库表。

#### /trace 字段

model span / drawer 增加：

- `account.email` / `account.accountId` / `credentialId`
- `clientRequestId` / `relayRequestId` / `providerRequestId`
- `server.status` / `server.ttft` / `server.duration`
- `serverUsage`
- provider usage limits：本地 usage sidecar → stats Window utilization（账号/窗口/usedFraction）

本地 session 内容仍是 `/trace` 的 prompt/response/tool 来源；sidecar 只注解。
- provider 标签统一按远端复合 id：`host-uk/antigravity-cli`、`host-uk/google-ai-ultra`。request/usage sidecar 由本地 extension 生成该前缀；edge 在 SSE 下发时补 `clientId`。历史 bare sidecar 在新 OMP 启动时迁移。
- 并发席位同样按复合 provider 配置：`providers.maxInFlightRequests` 的 key 是模型的 `inFlightKey`（远端模型为 `host-uk/<upstream>`），不是裸 `host-uk`；同一本机 config root 的所有 OMP 通过 daemon slot broker 共享。


#### 实现顺序

1. `AssistantMessage.clientRequestId` + pi-native header。
2. auth-gateway `ProviderMetadataSink` + start/end emit；用 fake sink 测 event 无 body。
3. edge `/v1/provider-events` + `/internal/provider-events` + 内存 hub。
4. local extension SSE client + sidecar。
5. stats trace merge + SpanDrawer；ETag 包含 sidecar 版本。
6. connect 增加 events token/URL；重新 build `omp-relay` / `omp-auth`，部署后重启本地 OMP。
7. gateway 定期发 `usage.snapshot`；本地写 `provider-events/usage/`；stats Window utilization 合并并按目录指纹失效 60s 缓存。

部署注意：connect 每次会重新签发 server 叶证书并重写本地 `server.pin`。运行中的 OMP 仍持有旧 pin/client cert，在 connect 完成到 OMP 重启之间发起模型请求会报 `certificate does not match tls.pinFile (possible MITM)`。标准顺序是先停 OMP，或部署完成后立即 hot restart，再恢复模型流量。

## 8. Bridge

bridge 是 relay 侧 harness 调用本机执行的通道：

```text
relay omp-relay edge（WSS /v1/tools/bridge）
  → loopback tools broker（omp-relay tools）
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

### 8.1 WSS 防掉连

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

### 8.2 多 session 与多进程

- 同一个 OMP 进程内（主 session、subagent、并行 session）共享一个 RemoteRuntime、一个 inventory watcher、一套 TLS 代理和一个 bridge；sessionStart/sessionShutdown 用引用计数，最后一个 session 才释放。
- 模型请求可以并行；edge 的 `requestsPerMinute`/`maxConcurrentStreams` 按 edge client token 计数，同一 token 的所有 session 共享额度。
- 独立 OMP 进程不共享进程内 bridge。tool-broker 目前只接受一个 active bridge：
  - 不同 bridgeId：第二个连接收到 `4429`，原 bridge 继续服务；
  - 相同 bridgeId：新连接 `4409` 替换旧连接，旧 in-flight job 失败。
- 因此一个 bridge identity 只应运行一个 OMP 进程；多进程工具执行需要后续的 shared local bridge daemon 或 broker 多 bridge 路由。
- 以上“多 session”是客户端进程内的共享与分包，不涉及 relay 端口分配；relay 端口在 connect 安装期确定（见 §5.2 S4）。

## 9. Provider / 模型

### 9.1 Provider 名与多段 model id

OMP 的选择器格式是 `provider/model`，解析时只按**第一个 `/`** 切分 provider，其余全部作为 model id。model id 本身可以继续包含 `/`；catalog 已有 `moonshotai/Kimi-K2.7-Code`、`openai/gpt-oss-120b` 等多段 id。

因此：

- `uk/google/gemini-...` 是合法的：provider=`uk`，model id=`google/gemini-...`。
- `uk/openai-codex/GPT-6.2-sol` 是合法的：provider=`uk`，model id=`openai-codex/GPT-6.2-sol`。
- 不需要把远端模型 id 扁平化；保留 upstream 原始 id，避免映射丢失。
- provider 名只需要在本地唯一，且不与内置 provider 冲突；`uk` 这种命名空间不会影响 model id 里的 `google`/`openai-codex`。
- 模型浏览器/搜索只把第一个 `/` 前的部分当 provider 查询；其余部分用于 model id 搜索。
- 需要避免的是：provider 名直接复用 `openai`/`anthropic` 等内置名；那是覆盖/歧义问题，不是多段 model id 问题。

决策：provider 名默认禁止内置名和跨 remote 重名；确需覆盖时必须显式 `--force-provider`。多段 model id 保留原样，不扁平化。

### 9.2 为什么用自定义 pi-native stream

OMP 内置的 `transport: pi-native` 模型发现按 gateway 返回的 `provider` 字段过滤，适合“把某个内置 provider 整体改道到 gateway”，不适合多个 remote 的自定义 alias。因此：

- extension 为每个 remote 注册一个用户命名 provider；
- provider 使用自定义 `streamSimple` 调 relay 的 `/v1/pi/stream`，模型 id 保持 gateway-qualified；
- 模型目录通过 relay 的 `/v1/pi/models` 拉取，过滤后注册；
- 这样既保留 pi-native 的 lossless 字段，又保留多 remote alias。

未来如果 OMP 原生 pi-native 支持 alias-aware discovery，extension 可以进一步变薄。

### 9.3 模型面

- 模型注册、目录缓存、模型选择、角色、`disabledProviders` 复用 OMP 原生 provider 逻辑。
- extension 负责 transport（TLS/mTLS）、edge token、bridge、connect/login/status，以及实时 apply/watcher。
- pi-native 请求保留 thinking、cache marker、tool call、图片、tool choice 等字段；不经过 OpenAI 翻译。
- Gemini 模型由 gateway catalog 提供，例如 `google/gemini-...`；本机选择 `uk/google/gemini-...`。
- v1 不注册独立 Gemini provider，不生成 `gemini.token`。
- serve/GPU 模型不在 v1 范围内；未来 serve upstream 走 `omp-relay` 配置，GPU 生命周期走 §6.5 的 `omp-serve` profile。

## 10. 安全不变量与接受的风险

不变量：

- 公网必须 mTLS + bearer；裸 bearer 公网配置拒绝。
- 模型 token、tools token、gateway token、broker token 不复用。
- upstream 凭证只在 relay 的 `omp-auth` broker；本机只有 edge token/mTLS 身份。
- `omp-relay` 的 edge/tools 进程不包含 provider 凭据逻辑；认证只在 loopback 的 `omp-auth`。
- `omp-auth` 只负责登录认证；会话 context 始终留在本机，不经过 relay。
- `omp-auth` 复用 coding-agent 的 auth CLI（不修改 upstream）；当前构建包含 agent config 子图（142MB），闭包审计为警告，`--strict` 可选。
- Gemini API key 由 `login google` 存入 auth-broker；不进入 `/etc/omp-relay` 环境变量。
- 四个服务使用专用 HOME `/var/lib/omp-relay`；`omp-relay login` 透传时设置同一 HOME，凭据不写入 `/root/.omp`。
- forward egress：connect 默认 monitor，`--egress pin` 生成 enforce+failClosed；手写 config 的安全默认是 enforce+failClosed。复用 gate/shared 的 ip-watch/probe；入站网络不由 OMP 管理。
- 不做 SSH tunnel 数据面；SSH 只做控制面。
- 不记录 body；不建 relay session；不装 agy。
- tool bridge 独立 token；默认常开但可 pause/revoke。
- 远端 config 由 connect 生成，不接受手写占位符。
- 迁移删除 `/opt/omp-uk` 前先备份；不删除任何凭据 store。

明确接受的风险：

- 明确选择单用户：服务、login、agy 全部以 SSH 登录用户（默认 root）运行，不做用户层隔离；被入侵时按全机权限对待。只保留独立 HOME `/var/lib/omp-relay` 做 store/路径分离，`--service-user` 仅作显式逃生口。
- relay 内存可见 prompt/response 明文（TLS 终止的固有边界）。
- bridge permissive 默认下，relay 被攻破等于本机远程 shell；v1 仅靠 mTLS/token、资源上限、审计和 pause，classifier 是后续防线。
- mTLS 证书身份未绑定 bearer client id；吊销靠 token + 证书轮换/CRL（后续）。
- 云安全组/DNS/主机防火墙仍需人确保 443 可达；connect 不能替云平台开墙。

## 11. 测试方案

### 11.1 L0 配置、类型与构建

- `packages/remote-models`：config schema、TLS/mTLS 规则、pi-native upstream、provider/upstream 校验、路径/查询/模型前缀、token 分离、tools 生成配置。
- `.omp/extensions/remote-models`：per-remote 文件解析、provider 名唯一/内置名拒绝、TLS 三件套、bridge 配置、install 块、无 gemini section。
- `omp-auth` 构建：种子清单 → 闭包 → 生成树 → 审计；闭包禁止 agent/TUI/modes/tools 模块；体积预算；`omp-auth --help` smoke。
- `omp-relay` 构建：edge/tools 入口、argv 胶水、`omp-auth` 路径解析。
- `bun check` + 构建受影响二进制。

### 11.2 L1 server 单元/集成

- mTLS：无 client cert/错误 client CA 握手失败；有效 cert + 错误 bearer 401；有效 cert + bearer 200；server cert 只由 server CA 签发，client cert 只由 client CA 签发。
- pi-native：`/v1/pi/models` 过滤、`/v1/pi/stream` SSE 透传、model 校验、客户端凭证剥离、gateway bearer 注入。
- forward：gateway 404/413/429、egress enforce/drift、gateway token 注入、客户端凭证剥离。
- tools bridge：独立 tools token、模型 token 不能进 tools、单桥 4429、帧缓存、关闭传播、broker token 注入。
- 日志：不得出现 body/Authorization/x-goog-api-key/证书；`/healthz` 最小元数据。

### 11.3 L2 client extension

- 多 remote：注册多个 provider、provider 名唯一、同名 model 在不同 provider 下可区分。
- 实时应用：connect/remove/login 和文件 watcher 新增/删除/改名 provider、重建 TLS 代理、重读 tokenFile；活动流不崩，新请求走新配置。
- pi-native 自定义 stream：模型 id、thinking/cache 字段、SSE 错误传播、本地 alias 不泄漏到 gateway。
- bridge：默认自动连接、pause/resume、断线重连、心跳超时、single-flight、subagent 不重复连接。
- TLS proxy 与 tools bridge：server CA 校验证书链 + 精确 pin server 叶证书、客户端证书、代理/bridge 失败 fail-closed。
- login：manifest 三级解析、`--remote-login` 覆盖、缺失报错、不再有路径探测。

### 11.4 L3 E2E

- fake pi-native gateway：本机 OMP → mTLS edge → fake gateway，验证模型目录、SSE 流和 tool call 字段往返。
- tool bridge：mTLS edge → loopback broker token 注入 → 本机 `whoami` → WSS stdout/result 返回。
- 多 remote 切换：两个 fake remote，分别选择各自的 `provider/model`，模型请求路由正确。
- 不访问真实 Gemini/OpenAI/Codex。

### 11.5 L4 connect / login（mock）

- connect：mock SSH/rsync 目标，验证 host key 确认、SSH 预检、443 TCP 探测、生成 config/证书/token、`omp-relay`+`omp-auth` 安装、systemd 写入、manifest 写入、幂等升级、失败回滚。
- 旧布局：v6 `omp-remote*` 三件套与 `/opt/omp-uk` 迁移；确认旧服务停用后 443/8787/8788/8789 释放；备份、stop/disable、删除、`--keep-legacy-omp`、dry-run 报告；凭据 store 不删除。
- 端口：迁移后标准 8787/8788/8789；被其他进程占用时自动选空闲端口并写入 manifest。
- 服务 HOME：四个 unit 的 `HOME=/var/lib/omp-relay`；login 透传设置同一 HOME；凭据不写入 `/root/.omp`。
- connect 在没有 `serverConfigFile` 时生成完整 forward 配置；catalog 为空仍算安装成功。
- connect 续接已有 server：不重复安装，仅写本地配置并 health/mTLS/model 检查。
- 443 不可达：停止，明确报告主机/云/DNS 层，不写本地 remote。
- SSH config：用临时 Host alias/IdentityFile/ProxyJump 验证系统 ssh/rsync 继承；ssh-copy-id 场景不再提示密码。
- login：mock `omp-auth`，验证 `omp-relay login` → exec argv → device code/浏览器路径、Google API key 登录、状态刷新、凭证不出 relay；不触发真实 OAuth；manifest 缺失即报错。
- 密码只验证进入受控 PTY，不进入 argv/日志/输入历史。

### 11.6 WSS 长连与故障注入

- 模拟 broker 重启、edge 重启、网络断开、心跳丢失、`1006/1011/4000/4408`：自动退避重连。
- `4401/4403/4409/4426/4429` 和证书失败：标 blocked，不无限重连。
- 在途 job 断线：本地 kill、broker 标 `bridge_disconnected`、不自动重放。
- 多 session 共享 bridge；pause 后不重连；resume 后恢复。
- 跨进程 broker：不同 bridgeId 4429、同 bridgeId 4409 的行为有测试记录。
- 并发模型发现/请求和共享 edge token 限额。

### 11.7 L5 安全验收

- 公网裸 bearer / 无 client cert 配置必须被 config + 启动双重拒绝。
- 模型 token 与 tools token 双向隔离；跨 remote 不复用。
- upstream 非 loopback http + bearer/inject 配置拒绝。
- 日志脱敏扫描：无 body/token/证书/真实地址。
- bridge 常开时 pause 能立即阻断新 job；审计只写元数据。
- classifier 未实现时 `mode=off`；未来 enforce 的 fail-closed/只收紧行为要有单测。
- `omp-auth` 闭包审计：警告模式报告 agent 模块；`--strict` 可在未来 CI 强制；不新增 package.json 对 coding-agent 的依赖。部署测试需验证 `pi_natives` addon 安装后 `--help` 可用。
- 所有测试使用 fake credentials；真实 Gemini/Codex 请求需单独授权。

### 11.8 运行命令

```bash
bun test packages/remote-models
bun test .omp/extensions/remote-models
bun check --no-script -p packages/remote-models/tsconfig.json
bun check --no-script -p .omp/extensions/remote-models/tsconfig.json
bun run build  # packages/remote-models
```

## 12. 路线图与当前差距

实现顺序（v7）：

1. ✅ `omp-auth` 入口 + 构建（闭包审计警告）；`omp-relay` 入口（edge/tools/login/auth）。
2. ✅ extension `install.login.command`；host-uk 手工部署 + 真实链路验证。
3. ✅ connect 双二进制 + manifest + 四个 unit + 服务 HOME + 旧布局/`/opt` 迁移。
4. ✅ 完整 host-uk connect 验收：四 unit active、443/mTLS、tools bridge online。
5. ✅ 真实 provider login 与推理（google / Gemini 4 Hydrogen，75 models）；未来 action 级拆分 / `--strict`（需改 upstream，暂缓）。

未来：serve/volc 生命周期（`omp-serve` profile）、GPU 模型 recipe、alias-aware 原生 pi-native、mTLS admin 控制面、多进程 shared bridge daemon。

当前实现差距：

- `omp-relay`（edge/tools/login/auth）与 `omp-auth`（broker/gateway/login）已实现并构建；`omp-relay` 19/19、`omp-auth` 10/10 测试通过。
- extension 已接入 `install.login.command`；真实 host-uk 链路已验证：extension → SSH → `omp-relay` → `omp-auth`（bogus provider 正确失败）。
- host-uk 已完成真实 v7 connect：`/usr/local/bin/omp-relay`、`omp-auth`、addon、`/etc/omp-relay/{config.yaml,tools.json,auth.env,edge.env,tools.env,tls/,install.json}`；四个 `omp-relay-*` unit active；443 与 8787/8788/8789 监听；本地 inventory 写入 install 块。
- 真实 provider login 已完成（google）；catalog 75；host-uk 真实推理 200（`pi.stream model=google/gemini-4-hydrogen`）。
- WSS bridge 已有本地 OMP session online；多个本地 OMP 进程会触发 409 busy（单桥设计，见 §8.2）。
- 2026-12-12 host-uk 已切换为 client CA / server CA 分离；relay 只信任 client CA，本机只信任 server CA；模型 TLS proxy 与 tools WSS 都 pin server 叶证书。四 unit 仍 active，catalog 79。**已在运行的 OMP 进程需重启一次**，才会加载新的 bridge pin 代码。
- `omp-auth` 闭包审计为警告（585 agent modules，142MB）；coding-agent upstream 未修改。
- 远端本地构建明确不支持；所有产物在开发机构建后直传。
- connect 已实现 legacy cleanup（v6 三二进制/四 unit 与 `/opt/omp-uk` 备份后停用/删除）；host-uk 上没有 legacy（此前已手工清理，备份 `/root/omp-legacy-backup-20261211-135753.tar.zst`）。
- 服务 HOME `/var/lib/omp-relay`、端口分配、四 unit 已在真实 install 中验证；`omp-relay login` 与 broker/gateway 共享 HOME。
- server 只支持 `wire: pi-native`、`/v1/pi/models`、`/v1/pi/stream` 和空 catalog ready；OpenAI 兼容面与 native Gemini adapter 已删除。
- extension 只读 `remotes/*.json`，统一走自定义 pi-native stream 和 `/v1/pi/models`；旧 `/v1` baseUrl 与 `gemini` section 会被 inventory 直接拒绝，`OMP_REMOTE_CONFIG` 单文件回退已删除。
- connect 已迁移到 v7：双二进制 + addon 直传、四 unit、manifest、legacy cleanup、端口自动选择、`--egress`/`--dry-run`；relay HTTP 请求显式 `proxy: ""`，绕开 `PI_PROXY`。
- bridge 已把 4429 归入 permanent；证书类错误首次 blocked，通用 TLS 握手错误连续 2 次后 blocked，网络 errno 仍按 transient 重连。
- 多进程仍只有一个 active bridge；彻底解决需要 shared bridge daemon 或 broker 多桥路由。

## 附录：历史验证里程碑

- 2026-12-10：P0/P1 客户端 extension、auth-broker/gateway、mock 闭环；P2 fake Codex → 本机 bash → `yes, i get wuji`。
- 2026-12-11：`packages/remote-models`、`.omp/extensions/remote-models` 落地；mTLS 强制、native Gemini passthrough、工具桥 WSS mTLS。
- fake Gemini E2E：mTLS edge → native Gemini mock → 本机 `whoami` → `yes, you're wuji`（历史路径，v7 起不作为部署路径）。
- 工具桥 E2E：mTLS edge → broker token 注入 → 本机 `whoami` → `stdout: "wuji\n"`。
- 2026-12-11（v6）：口径统一为 gateway/pi-native；connect 生成配置、443 预检、sidecar、WSS 防掉连纳入设计。
- 2026-12-11（v7）：远端收敛为 `omp-relay` + `omp-auth`；`omp-auth` 构建期 cherry-pick；install manifest；删除旧 `/opt` OMP；login 只读 manifest；服务 HOME 隔离。RFC 合入本文件，独立 RFC 删除。
- 2026-12-11：host-uk 旧 OMP 环境清理完成（四 unit、`/opt/omp-uk`、`/usr/local/bin/omp-remote*`、`/etc/omp-remote`、`/etc/omp-uk`、`/home/wuji/.omp`），备份 `/root/omp-legacy-backup-20261211-135753.tar.zst`；v7 从干净主机开始。
- 2026-12-11：BBR + `tcp_mtu_probing=1` 持久化于 host 与 host-uk，修复长 RTT/低 PMTU 链路（RTT ~467ms，pmtu 1422；大文件传输从 ~24KB/s 提升到 ~0.9MB/s）。
- 2026-12-11：v7 connect 在 host-uk 真实完成：四 unit active、443/mTLS、tools bridge online；manifest/本地 inventory 写入；catalog 0 等待真实 provider login。
- 2026-12-11：`/remote-models login` 无 provider 时显示 `remote/Provider` picker；不再默认 `remote.provider` 为 OAuth provider。
- 2026-12-11：修复 OAuth login：远端 readline prompt 无换行会被吞掉；改为 stdin=pipe + 本地 `ctx.ui.input` 桥接（API key 写回 relay），omp-auth login 传 openBrowser=true；relay 检测 VNC `:2`/用户 wuji 并以 wuji 打开授权页。实测 VNC 窗口 “Welcome back - OpenAI”，Chrome 历史含当前授权 URL。
- 2026-12-11：login 期间 Ctrl+C/Esc 通过 raw terminal input 监听 abort SSH child；本地输入取消同样 abort。
- 2026-12-12：`packages/remote-models` 完成 pi-native-only 重构：`server/`（edge+relay CLI）、`adapters/`（upstreams+tools-broker）、`auth/`，新增 `RelayService`；删除 OpenAI 兼容面、native Gemini `wire`/`gemini.ts`。extension 同步删除旧 `/v1` provider、Gemini section 和 `OMP_REMOTE_CONFIG` 回退，只保留 pi-native。201 包测试 + 236 extension 测试通过；OMP 端到端 fake/真实推理均通过。`deploy/profiles/` 旧模板同步改为 pi-native 或标注 legacy。
- 2026-12-12：host-uk 真实模型推理验收：edge `pi.models` 2×200、`pi.stream` 2×200（`google/gemini-4-hydrogen`）、本地 TLS proxy 2/0 failures、catalog 75；bridge 409 busy 属另一 OMP 进程持有唯一 bridge。见 §7.1。
- 2026-12-11：`omp-relay`/`omp-auth` 实现并部署到 host-uk；extension login manifest 链路真实跑通（bogus provider 正确报错）；`omp-auth` 审计改为警告（142MB，upstream 未改）。
- 2026-12-11：确定直连方案（BBR+MTU 后 ~1.27MB/s）；不做远端本地构建，connect 直传预编译产物。
- 2026-12-11：real host-uk 通过 OMP 标准命令 `omp --mode json -p "/remote-models connect host-uk"` 完成首次安装；公网 443/mTLS、pi-native 空 catalog、tools broker 与 WSS bridge online 验证通过；模型 catalog 仍为 0，等待 relay 侧 login。
- 回归：remote-models 201 tests、extension 236 tests，类型检查/构建通过（relay/auth 均构建成功）。

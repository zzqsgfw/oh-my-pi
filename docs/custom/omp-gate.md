# OMP Gate 容器与 `/ip-gate` 调参方案

状态：Draft  
日期：2026-12-10  
范围：本机出口 IP 门卫、DNS/纯净度调优、provider 统一出口；不包含 UK 侧 gateway 的具体实现。

## 1. 目标

- 用一个最小 Docker 容器 `omp-gate-container` 作为所有 provider 请求的本地出口门卫。
- gate 不改变出口 IP；它在转发前校验当前公司出口 IP 是否仍在允许集合内、纯净度是否达标。不通过就拒绝，让当前 agent turn 正常失败。
- 所有 provider（含 `host-uk` extension）都必须经过 gate，不能 bypass。
- `/ip-gate update` 调用当前模型，作为 skill 对着 cdnping / ip125 / ip.net.coffee / trace 指标调 `~/.config/omp/gate/config.json`，提高 gate 出口的纯净度指标。
- 配置只由该 skill 的 apply 流程更新；不再有 `/ip-gate lock`。

非目标：

- 不用 UK tinyproxy 做全局出口；UK 只保留独立 provider / UK 侧自检。
- WebRTC 是浏览器侧 UDP 泄漏面，不经过 gate；gate 不提供 WebRTC 配置或指标。需要时单独给浏览器配 `WebRtcIPHandlingPolicy=disable_non_proxied_udp`（Chrome）或 `media.peerconnection.ice.proxy_only=true`/`media.peerconnection.enabled=false`（Firefox）。
- 不 vendor `shadow_machine` 镜像；不把宿主机源码目录 bind-mount 进容器。
- 不让 DNS 改变出口 IP 的固有声誉；DNS 只影响解析、GeoDNS 边缘和 DNS leak。

## 2. 运行模式

| 模式 | 行为 | 配置 |
|---|---|---|
| `on` | 执行出口 IP / 纯净度 / DNS / trace 检查；不通过则拒绝转发 | 只读 |
| `dry-run` | 执行全部检查并记录指标，但永不拦截；`/ip-gate update` 调参专用 | 仅 update skill 可写 |
| `off` | 完全关闭 gate 影响：不检查、不拦截，纯转发；给用户使用 | 只读 |

- gate 容器在三种模式下都保持运行。运行中的 OMP 进程 `PI_PROXY` 是启动快照，停容器会直接切断 provider 请求。
- `off` 是用户模式，目标就是“gate 完全不影响你”；不是调参模式。
- `dry-run` 是唯一的调参模式；因为检查仍在执行，指标才有意义。调参不能在 `off` 下进行（结果全是零）。
- `/ip-gate update` 必须要求/进入 `dry-run`；调参结束由 finalizer 自动切 `on`（复用 `/ip-gate on` 的完整性、egress、purity、DNS、trace 校验）；校验失败或 gate 被外部切到 `off` 时留在原模式并明确报告。`/ip-gate update --stay-dry-run` 则结束时保持 `dry-run`。
- `/ip-gate on` 仍然需要用户确认；模型不得直接调用 on 或 admin mode。唯一的例外是 update finalizer，它必须消费 tuning session token，且只按 update 时记录的目标模式执行。

## 3. 命令与 skill

```text
/ip-gate status        # 读 gate /state，不调模型
/ip-gate update [--stay-dry-run]
                       # 进入 dry-run，发送 ip-gate-tuning skill prompt；默认结束后自动 on
/ip-gate dry-run       # 切到 dry-run；检查/记录，不拦截
/ip-gate off           # 切到 off；完全不影响 provider
/ip-gate on            # 切到 on；先校验，再拦截
```

- 不再有 `/ip-gate lock`。
- `extensions/ip-gate` 取消，统一并入 `packages/gate`，由 built-in slash command 暴露。
- skill 固化在 `packages/gate/skills/ip-gate-tuning/SKILL.md`，`/ip-gate update` 构造 skill prompt 发给当前模型。
- `/ip-gate update` 的 prompt 必须写明：
  - 当前模式必须为 `dry-run`；
  - 只允许改 `tunables`，不得改 `guardrails`；
  - 只允许通过 `omp gate bench` / `omp gate config apply` 工作；
  - 结束后必须调用 `omp gate update finish --session-token <token>`；
  - 不得直接执行 `/ip-gate on` 或调用 admin mode。

## 4. config.json

路径：`~/.config/omp/gate/config.json`。属于本机，不进仓库；仓库只提供 schema、校验和默认值。

所有纯净度 benchmark 都写在 config，由 `packages/gate` 处理。核心结构：

```json
{
  "gate": { "port": 3128, "defaultMode": "dry-run" },

  "dns": {
    "servers": ["<sg-dns-1>", "<sg-dns-2>"],
    "candidates": [["<sg-dns-1>", "<sg-dns-2>"], ["<sg-dns-alt>"]],
    "protocol": "udp",
    "timeoutMs": 2500,
    "cacheTtlSec": 300,
    "leak": {
      "url": "https://d.ip.net.coffee",
      "forbidCountries": ["CN"],
      "requireCountries": ["SG"],
      "requireAnyResolver": true
    }
  },

  "traces": {
    "hosts": { "chatgpt": "chatgpt.com", "claude": "claude.ai", "cloudflare": "1.1.1.1" },
    "requireLoc": "SG",
    "requireWarpOff": true,
    "requireGatewayOff": true,
    "requireApiOpenai": true
  },

  "purity": {
    "sources": {
      "cdnping": { "url": "https://cdnping.org", "timeoutMs": 10000 },
      "ip125": { "url": "https://ip125.com", "timeoutMs": 10000 },
      "risk": { "url": "https://ip.net.coffee", "timeoutMs": 8000 }
    },
    "requireSources": ["cdnping", "ip125"],
    "hardFlags": ["tor", "proxy", "vpn", "abuser"],
    "blockSuspicious": true,
    "maxRisk": 50,
    "minTrustScore": 0,
    "classification": { "denyRegex": [], "hosting": "warn" },
    "country": {
      "mustMatchTrace": true,
      "forbid": ["CN", "HK", "MO", "RU", "KP", "IR", "SY", "CU", "BY", "VE"]
    },
    "asn": { "allow": [], "deny": [] },
    "isp": { "allow": [], "deny": [] },
    "signals": { "deny": [] }
  },

  "egress": {
    "probeUrls": ["<ip echo / trace endpoint>"],
    "allowed": ["<company SG IP/CIDR>"],
    "intervalMs": 10000,
    "freshnessMs": 15000,
    "failClosed": true
  },

  "providers": {
    "gated": ["openai-codex", "codex", "openai", "anthropic", "antigravity-cli", "uk-relay"],
    "hosts": {
      "openai-codex": ["chatgpt", "cloudflare"],
      "openai": ["chatgpt", "cloudflare"],
      "anthropic": ["claude", "cloudflare"],
      "antigravity-cli": ["cloudflare"],
      "uk-relay": ["cloudflare"]
    }
  },

  "tuning": {
    "allowedPaths": [
      "dns.servers", "dns.candidates", "dns.protocol",
      "dns.timeoutMs", "dns.cacheTtlSec"
    ],
    "maxIterations": 6,
    "minImprovement": 0
  }
}
```

`guardrails` 包括 `egress.allowed`、`purity.hardFlags/maxRisk/minTrustScore/country`、`dns.leak.forbidCountries`、`providers.gated`。这些字段不能被 update skill 修改；`config apply` 校验这些路径的 hash 未变，否则拒绝。

`dns.leak.url` 只是 ip.net.coffee 旧检测的 fallback；实际以 BrowserLeaks 为主（见 §7）。`purity.sources.risk.url` 是 ip.net.coffee，403 时自动回退 IPinfo privacy。

首次运行：新 clone 后直接运行 `omp`。若 `~/.config/omp/gate/config.json` 不存在，启动器会先执行 `packages/gate/src/host/bootstrap.ts` 自动生成配置（已有配置绝不覆盖，`created:false`）：

- DNS：出口在 SG 时优先使用 Singtel 的新加坡 resolver `165.21.83.88` / `165.21.100.88`，再追加 `resolvectl status` / systemd-resolved resolv.conf / 非 loopback `/etc/resolv.conf` 的探测集；忽略 `127.0.0.53`、`::1` stub。`dns.candidates` 由 Singtel、探测集、Cloudflare、Google 去重组成。实测公司 DNS 会经中国广州 Chinanet resolver 泄漏，不能作为主 DNS。
- 出口：用 `node:https` 直连 `https://chatgpt.com/cdn-cgi/trace`（失败再试 `https://1.1.1.1/cdn-cgi/trace`），不经过 `HTTP(S)_PROXY`。探测到出口 IP 时写 `gate.defaultMode=dry-run`、`egress.allowed=[该 IP]`；探测失败则写 `defaultMode=off`、`egress.allowed=[]`，先保证 gate 不拦截 provider 流量。
- 纯净度：`purity.requireSources=["cdnping","ip125"]`，risk 由 ip.net.coffee → IPinfo privacy flags 回退；`dns.leak.requireAnyResolver=true`，DNS leak 用 BrowserLeaks 主检测、ip.net.coffee 旧接口仅作 fallback。
- `OMP_GATE=0` 完全绕过 gate（也不执行 bootstrap）；自定义 `OMP_GATE_CONFIG` / `OMP_GATE_STATE_DIR` 仍然生效。生成的配置带 integrity marker，只是调参起点，之后仍由 `/ip-gate update` 的 apply 流程更新。

### 纯净度 benchmark

`packages/gate` 直接执行：

- cdnping：`country / classification / risk / native / signals / flags(proxy,vpn,tor,hosting) / suspicious`
- ip125：`country / classification / risk / signals / flags(proxy,vpn,tor,abuser,hosting) / suspicious`
- ip.net.coffee：`trustScore / asn / isp / country / residential / datacenter / vpn / proxy / tor / abuser / crawler`
- DNS leak：`resolvers / geo(country,isp) / hasChinaResolver / ispSet`
- traces：`ip / loc / colo / warp / gateway`
- `api.openai.com` 可达性

评分顺序：先过 guardrails，再比较 `problems → risk/trust → DNS leak → trace loc → latency`；不允许通过放宽阈值或删除 hardFlags 来“提高分数”。

## 5. `/ip-gate update` 调参流程

1. `/ip-gate update` 自动切换到 `dry-run`（当前是 `on` 或 `off` 都直接切；不再要求用户先手动切）。切换后创建 tuning session。
2. 创建 tuning session，生成 draft：`~/.local/state/omp/gate/config.draft.json`。
3. 向当前模型发送 `ip-gate-tuning` skill prompt；模型通过以下命令工作：
   - `omp gate bench --json`：采集当前 gate 出口的完整 purity/DNS/trace 指标；
   - `omp gate bench --config <draft> --shadow`：用候选配置在独立 shadow gate 上测试，不影响 live 转发；
   - `omp gate config apply --draft <path>`：校验 guardrails 和白名单后原子替换 config，备份旧文件；
   - `omp gate update finish --session-token <token>`：作为最后一步消费 tuning session。
4. 模型只修改 `tuning.allowedPaths`；发现没有任何提升时，必须如实报告，不能改 guardrails。
5. finalizer 消费 token 后：若 update 未带 `--stay-dry-run` 且 gate 仍在 `dry-run`，复用 `/ip-gate on` 的完整性、egress、purity、DNS、trace 校验并自动切 `on`；校验失败则保持 `dry-run` 并在最终报告里说明原因。`--stay-dry-run` 时只结束 session，模式不变。

配置写入约束：

- 直播 config 不直接由模型编辑；只接受 `config apply` 的原子写入。
- apply 带 tuning session token；session 过期/结束后拒绝写入。
- 旧 config 保留备份；写入后 gate 校验签名/hash；手动改坏且无签名的 config 不会被 `on` 接受。
- 同 UID 下这不是强安全边界；若要硬隔离，需要独立用户/root helper。文档按“工作流 + 校验”实现。

## 6. 出口 IP 检查

- gate 启动后先探测出口；失败则 `/healthz` 不健康，启动器不 exec OMP。
- 每个新 CONNECT，在回 `200 Connection Established` 前检查：
  - 缓存新鲜且在 `egress.allowed` → 放行；
  - 否则现场探测；不匹配 → `403` + `X-OMP-Gate-Reason: egress_ip_drift`，不建上游连接。
- 后台 watcher 周期性探测；漂移时：
  - 标记 unhealthy，拒绝所有新请求；
  - 主动销毁所有活跃隧道，避免长连接继续使用旧 IP。
- `failClosed`：探测不可用超过宽限期就拒绝，不允许未知出口放行。
- `on` 时还会校验 purity/DNS/trace；`dry-run` 同样采集但不拦截；`off` 不采集/不拦截。

拒绝必须是普通的 provider 网络错误，让当前 turn 正常中断；不得触发 `unhandledRejection` / postmortem。

## 7. DNS

- 所有域名统一使用新加坡 DNS，不做域名分流。
- DNS 是 host-local config；`packages/gate` 生成容器 DNS 配置并校验可达性。
- `/ip-gate update` 在 `dns.candidates` 中搜索，目标是最大化 purity/DNS leak/trace 指标；结果写回 `dns.servers`。
- DNS 不能改变出口 IP 的固有声誉：cdnping/ip125 对 IP 本身的 vpn/hosting/abuser 标记不会因换 DNS 改变。如果指标卡在 IP 声誉，skill 必须报告“无提升”，不能改 guardrails。

2026-12-10 实测结论：

- `ip.net.coffee` 的 `/api/iprisk/<ip>` 对本机出口返回 403（该 IP 无记录），`/api/dns/result` 无 resolver 记录，不能作为硬依赖。risk 改用 IPinfo `widget/demo/<ip>` 的 `privacy.vpn/proxy/tor/hosting` 作为 fallback；ip.net.coffee 有数据时仍优先。
- DNS leak 改以 BrowserLeaks 为主：请求 `https://<12位随机token>.dns4.browserleaks.net`，返回 `{resolverIp: [country, location, isp]}`。公司内部 DNS 实测出现广州 Chinanet 的 CN resolver；Singtel DNS `165.21.83.88/165.21.100.88` 返回 Singtel SG resolver；Cloudflare/Google 对该测试域名不解析或 no answers，不能作为本机主 DNS。
- 线上使用 Singtel DNS，`dns.leak.requireAnyResolver=true`、`forbidCountries=["CN"]`、`requireCountries=["SG"]`；full check 通过：本机 SG 公司出口，DNS resolver SG Singtel，trace SG/SIN，IPinfo privacy flags 全部 false，gate `on`。
- ip.net.coffee 的 DNS leak 只作为 BrowserLeaks 不可达时的 fallback；BrowserLeaks token 改为纯随机（时间戳前缀 token 会被 DNS 链路拒绝），并重试 3 个新 token。

## 8. 容器与启动

- 代码树：

```text
packages/gate/
  docker/Dockerfile.min
  skills/ip-gate-tuning/SKILL.md
  src/
    shared/ip-watch.ts        # 本地 gate + host-uk 复用
    shared/purity.ts
    shared/policy.ts          # guardrails/tunables 校验
    host/commands.ts          # /ip-gate
    host/config.ts            # draft/apply、备份、签名
    host/bench.ts             # omp gate bench，shadow gate
    host/launcher.ts
    host/client.ts
    container/main.ts
    container/modes.ts        # on|dry-run|off
    container/tunnel.ts
    container/dns.ts
  test/
```

- 启动器放在 repo：`packages/coding-agent/scripts/omp`。`~/.local/bin/omp` 只做软链。
- 最小镜像：`packages/gate/docker/Dockerfile.min`，以固定 digest 的最小 Bun 镜像为 base；`bun build` 生成 `gate.mjs`，构建进镜像；不挂载源码，不使用 `shadow_machine:latest`。
- 容器：`omp-gate-container`；只绑 `127.0.0.1`；`--read-only`、`--cap-drop ALL`、`no-new-privileges`、非 root、无 IPv6。
- 多个 OMP 共用一个 gate；代码 hash 变化才重建镜像。运行中 OMP 的代理 env 不改，gate 端口保持不变。
- Docker 构建自愈：如果 dockerd 的 HTTP(S)_PROXY 指向一个没有进程监听的 loopback 端点，首次 `docker build` 会报 `proxyconnect ... connection refused`；launcher 会从错误中解析该端点，在进程内临时绑定一个直连 CONNECT proxy，重试一次构建后在 `finally` 关闭，不留进程/端口。仅限 loopback 端点；非 loopback/其他错误原样失败，不会绕过 Docker 的代理配置。

## 9. host-uk 与不能 bypass

- `host-uk` 继续是 extension，注册为独立 provider，与 `openai-codex` / `openai` / `kimi` / `wuji` 同级；不写代理逻辑。
- 本机所有 provider 走全局 gate 代理；启动器清理/拒绝指向别处的 `PI_PROXY_<PROVIDER>` 覆盖；`uk-relay` 必须使用 OMP transport，不允许自定义 fetch/WebSocket 绕过。
- 本机 gate 检查“本机 → 公司新加坡出口”的 IP；UK API server 的出口由 host-uk 侧复用 `shared/ip-watch.ts` 自检，两者职责分开。
- 若 `uk-relay` 的 `baseUrl` 是本机 SSH tunnel（`127.0.0.1`），OMP 的 loopback 直连策略不会把这段流量送进容器；这是预期语义，UK 侧 API 必须用 `shared/ip-watch.ts` 自检其出口。只有远端 HTTPS endpoint 才由本机 gate 代理。
- 启动自检：所有已注册 provider 的代理必须解析为 gate URL，否则拒绝启动或报错。

## 10. 迁移与清理

- 删除旧 `omp-api-proxy` 容器/wrapper/软链逻辑；`~/.local/bin/omp` 改为 repo 启动器的薄软链。
- 删除 UK tinyproxy / `uk-tunnels` 里的 “OMP proxy 18888” 全局代理；UK 只保留独立 provider 和 UK 侧自检。
- 移除临时 3128→18888 转发；按新 gate 启动。
- 现有 `extensions/ip-gate` 删除或改为极薄兼容层，不再自己探测。

## 11. 测试设计与验收

原则：

- 默认确定性：CI 不依赖真实 provider、真实纯净度网站或公司出口。探测、DNS、上游连接、时钟全部可注入，用 fake 实现。
- 先测边界：模式、config apply、IP watcher、proxy 拒绝、no-bypass。
- 真实网络只做宿主 smoke，不进 CI；smoke 记录快照，不把某次 IP 结果写成固定断言。

### 11.1 分层

1. **单元测试**（Bun test）
   - config schema、guardrails 不可变、tunables 白名单；
   - `on/dry-run/off` 模式状态机与命令守卫；
   - purity 评估：hardFlags、suspicious、maxRisk、minTrustScore、country、ASN/ISP、signals、source 缺失；
   - DNS leak 判定、解析结果校验（私网/loopback/metadata/rebinding）；
   - IP watcher 状态机：启动探测、缓存新鲜度、漂移、探测失败、fail-closed、活跃隧道清理；
   - 拒绝码/协议/health 状态。

2. **契约测试**
   - cdnping / ip125 / ip.net.coffee / trace / DNS leak 的响应 fixture；
   - 解析器对字段缺失、类型错误、异常 JSON 的行为；
   - fixture 更新单独提交，避免上游改版静默破坏 gate。

3. **集成测试（gate 进程/容器）**
   - fake probe + fake DNS + fake upstream，起一个 loopback gate，用真实 HTTP CONNECT 客户端；
   - on 拒绝/放行，dry-run 只记录不拒绝，off 完全不影响；
   - 隧道建立、双向转发、客户端断开、上游断开、背压；
   - IP 漂移后新连接 403、已有隧道被关闭、reason header 正确；
   - config apply：授权/未授权、guardrails 变更拒绝、原子替换、备份、签名/过期；
   - 容器构建可选：仅当 Docker 可用时跑，检查 Dockerfile 路径、最小 base、无 shadow_machine、无 bind mount、只读/cap-drop/loopback。

4. **OMP 集成**
   - fake provider endpoint + gate，验证各 provider 的 transport 经 gate；
   - `uk-relay` extension 与普通 provider 同级，不得自定义 fetch/WS 绕过；
   - provider-specific proxy 覆盖被拒绝或校验失败；
   - gate 拒绝时 OMP 得到普通 provider 错误，当前 turn 正常结束，无 unhandled rejection / postmortem。

5. **宿主 smoke**
   - 真实公司出口 + 真实 gate 容器 + 真实 cdnping/ip125/ip.net.coffee/trace；
   - 跑 `/ip-gate status`、`/ip-gate update`（dry-run）、`/ip-gate dry-run`、`/ip-gate on`；
   - 记录 DNS profile、purity 快照、trace、active tunnel、拒绝原因；
   - DNS 候选调优只在宿主跑；不把真实 IP/评分写进 CI 断言。

6. **安全/故障注入**
   - probe 端点 down、DNS down、上游 refused、容器崩溃/重启、端口冲突；
   - CONNECT 到私网/loopback/metadata、DNS rebinding、非白名单端口；
   - 未授权 admin API、错误/过期 tuning token、手工改 guardrails；
   - 并发新建连接、多次漂移、漂移时正在传输的流；
   - `on` 时配置无效 → 拒绝开启；`dry-run` 时配置无效 → 继续转发但记录问题。

### 11.2 模式矩阵

| 用例 | on | dry-run | off |
|---|---|---|---|
| 检查执行 | 是 | 是 | 否 |
| 不通过时拒绝 | 是 | 否（只记录） | 否 |
| 配置可写 | 否 | 仅 update skill/apply | 否 |
| `/ip-gate update` 起点 | 自动切 dry-run | 允许 | 切换 dry-run |
| `/ip-gate update` 终点 | 默认 finalizer 校验后自动 `on` | `--stay-dry-run` 保持 dry-run | finalizer 默认校验后自动 `on` |
| 指标有意义 | 是 | 是 | 否（全零） |

补充固定用例：

- `update` 默认在 finalizer 校验通过后自动 `on`；校验失败或 gate 被外部改为 `off` 时保持原模式并报告。
- 直接 `/ip-gate on` 仍必须用户确认；模型只能通过带 tuning session token 的 finalizer 触发 update 的自动开启。
- `--stay-dry-run` 的 update 结束后保持 `dry-run`。
- `off` 下调参得到零指标，命令应提示先切 `dry-run`。

### 11.3 关键断言

- **config**：guardrails 任一路径变化 → apply 拒绝；tunables 变化 → 通过；直播 config 不经 apply 不被接受；备份可恢复。
- **IP watcher**：漂移后新 CONNECT 必须在发送任何上游字节前被拒绝；已有隧道必须被关闭；探测失败超时 → fail-closed。
- **purity**：任一新出现的 hard flag/suspicious/超阈值/国家不匹配 → on 拒绝；source 缺失且 requireSources → 拒绝。
- **DNS**：所有域名使用配置的 SG resolver；出现 CN resolver/私网结果 → 拒绝；候选测试只影响 shadow gate，不改变 live 转发。
- **proxy**：CONNECT 目标/端口白名单；拒绝私网/loopback/metadata；`X-OMP-Gate-Reason` 可读；客户端/上游断开无 fd/任务泄漏。
- **no-bypass**：`openai/openai-codex/anthropic/antigravity-cli/kimi/wuji/uk-relay` 的推理、OAuth/usage/发现流量都经过 gate；任何指向别处的 proxy 覆盖被启动自检拒绝。
- **host-uk**：UK side 复用 `shared/ip-watch.ts` 的测试与本地 gate 相同；注入 probe/clock，不依赖 Docker 或真实 UK。
- **OMP 错误语义**：gate 拒绝 → provider error；turn 结束；进程存活；无 `unhandledRejection`。

### 11.4 测试基建

- 位置：`packages/gate/test/`
  - `fake-probe.ts`、`fake-dns.ts`、`fake-upstream.ts`、`gate-harness.ts`、`config-fixtures.ts`；
  - `docker-harness.ts` 可选，Docker 不可用时 skip。
- 注入点：
  - `IpWatcher({ probe, clock, expected })`
  - `GateServer({ resolver, connect, mode, adminToken })`
  - `ConfigStore({ path, sessionToken })`
  - `DockerRunner` 接口，unit 用 fake，integration 用真实 Docker。
- 每个测试用临时 config/state 目录和临时端口；结束清理容器/监听器。
- OMP 集成测试复用现有 `trackUnhandled` 和 fake provider harness。

### 11.5 CI 与宿主

- CI：unit + contract + integration（无 Docker 时 skip Docker 部分）；不访问真实纯净度网站/公司出口。
- 宿主：`host` 上跑容器构建、真实 DNS/纯净度 smoke、`/ip-gate update` 流程和模式切换；结果记录到日志/报告，不作为稳定断言。
- 真实纯净度站点有速率限制；smoke 串行、带超时、缓存；失败不阻断 CI，只标记 smoke 不完整。

### 11.6 验收标准

- 单元/契约测试覆盖所有 guardrails、模式、IP watcher、DNS 和 purity 分支；
- 集成测试覆盖 on/dry-run/off、拒绝、漂移杀隧道、config apply；
- OMP 集成证明所有 provider 都经 gate 且拒绝不会杀进程；
- 宿主 smoke 能成功跑一次 `/ip-gate update`（dry-run）→ apply → dry-run 检查，并给出前后指标；
- 不引入对 `shadow_machine` 镜像、UK tinyproxy、旧 `omp-api-proxy` 的依赖。

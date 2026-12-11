> **Retired.** The lock-based gate in this extension has been replaced by the
> built-in `/ip-gate` command backed by `packages/gate` / `omp-gate-container`
> (docs/custom/omp-gate.md). This extension now only shows a migration notice;
> `status` / `check` / `lock` / `on` / `off` / `unlock` are no longer registered.
> The old `~/.omp/agent/ip-gate/state.json` is left untouched for stats.

# /ip-gate — 出口 IP 门控

锁定一次「可用出口」，之后每次请求 `openai-codex` / `openai` / `anthropic` / `antigravity-cli` 前自检；对不上或自检失败就**结束当前对话**（请求不发、进程不杀、会话可继续用）。

## 用法

```
/ip-gate status          查看门控、锁定值和最近检查
/ip-gate check           立即抓取一次指标（不锁定）
/ip-gate lock            检查 → 打开 3847 的 ip-check 页面 → 实时锁定面板 → 确认锁定并开启
/ip-gate lock --no-open  同上，但不打开浏览器
/ip-gate off             关闭拦截（保留锁定值）
/ip-gate on              重新开启
/ip-gate unlock          清除锁定并关闭
```

锁定和开关是全局的：写入 `~/.omp/agent/ip-gate/state.json`，所有新开的 omp 会话共享。执行 `/ip-gate lock` 的那个会话立即生效；**其它已经开着的旧会话需要重新打开才会加载本扩展。**

## 锁定窗口

`/ip-gate lock` 打开的是一个实时面板，不是一次性快照：

- 出口 trace 每 2 秒刷新，risk 每 30 秒、DNS 每 60 秒刷新，行首标出各自时间。
- `y` / Enter 锁定；`r` 立即刷新；`n` / Esc 取消。
- 按锁定时会先重抓一次完整检查，要求「新值与屏幕显示一致」；再等 1 秒抓第二次 trace，要求两次完全一致。任何一步不一致都会拒绝锁定、刷新显示并提示，不会把抖动中的值写进基线。
- 门控以面板里的 Bun/omp 出口为准；浏览器 ip-check 页面只是对照，若长期不同说明 Firefox 配了独立代理/分流。

## 锁定的指标

与 `http://127.0.0.1:3847/#/ip-check` 的数据同源：

- `chatgpt.com` / `claude.ai` / `1.1.1.1` 的 `cdn-cgi/trace`：出口 IP、地区 `loc`、`colo`、`warp`、`gateway`
- `ip.net.coffee/api/iprisk/<ip>`：trust_score、ASN、ISP、机房/VPN/代理/Tor/滥用标记
- ip.net.coffee 的 DNS 泄露检测：解析器列表、ISP、是否出现中国大陆解析器
- `api.openai.com` 可达性
- 第三方纯度 API：`cdnping.org/api/ip/<ip>` 与 `ip125.com/api/analysis?ip=<ip>`（慢循环每 15 分钟一次；只把 tor/proxy/vpn/滥用/可疑信号/risk≥50/国家不符作为硬拦截，机房/云标记只警告）

锁定时会拒绝：受限地区（CN/HK/MO/RU/KP/IR/SY/CU/BY/VE）、滥用记录、Tor、trust_score < 50、DNS 泄露。VPN/代理/机房 IP 只警告。

纯度 API 的 `HOSTING_CLOUD_CONTENT`、`hosting` 信号只写入状态/日志，不拦截；IP125 会把 SingTel 商业宽带标成云类，直接拿它当硬门控会误杀。

## 拦截规则

- **每个**被门控的模型请求前，实时抓 trace 与锁定值比对（并发请求共享一次探测）。IP、地区、warp/gateway 任一不同 → 拦截。
- 每次探测都带唯一参数并 `Connection: close`，且强制执行前先做一次冲洗探测：Bun 会复用 HTTPS 代理隧道，Clash 切节点后不这样做会一直看到旧节点的 IP（容器实测）。
- 慢循环（单一 leader 会话，60s 一轮）在后台刷新 trace、每 10 分钟刷 risk、每 15 分钟刷 DNS、每 15 分钟刷纯度 API；risk/DNS/纯度硬信号与锁定值不符时，后续请求直接拦截，并在状态栏、`/ip-gate status`、`gate.log` 与 stats 的 Network 页显示。
- 自检本身失败（trace 超时等）→ 同样拦截，fail-closed。
- 拦截时抛出一个终止性 provider 错误：当前 turn 结束并在对话里显示原因，**不调用 `ctx.abort()`、不杀进程**，避免 `omp --resume`。

## 限制

- 只覆盖模型请求（`before_provider_request`），不覆盖 OAuth 刷新、usage 查询等旁路请求。
- 如果 omp 走的是远端 auth-gateway，这里测到的是本机到 gateway 的出口，不是 gateway 到 OpenAI/Anthropic 的出口。
- 慢循环的 risk/DNS 结论最长有 10–15 分钟延迟；IP 变化由每个请求前的实时检查覆盖。

## 文件

- `index.ts` — 扩展：命令、请求前拦截、慢循环、状态栏
- `gate-core.ts` — 指标采集、锁定校验、比对、纯度探测、状态文件
- 状态/日志：`~/.omp/agent/ip-gate/state.json`、`gate.log`；可用 `PI_IP_GATE_DIR` 覆盖目录（测试用）

宿主侧新增了 `before_provider_request` 的拒绝返回值：扩展返回 `blockProviderRequest(reason)`，`ExtensionRunner` 在请求发出前抛错（普通 handler 抛错会被吞掉，不能用来拦截）。

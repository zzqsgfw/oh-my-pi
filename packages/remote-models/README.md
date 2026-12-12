# @oh-my-pi/omp-remote-models

Remote Models 的 relay 服务端包（v7）。

## 协议面

只暴露 pi-native：

```text
GET  /healthz          public liveness/readiness
GET  /v1/pi/models     bearer; pi-native catalog
POST /v1/pi/stream     bearer; pi-native streaming proxy
GET  /v1/tools/bridge  WSS; tools bridge (optional)
```

- OpenAI 兼容面（`/v1/models`、`/v1/chat/completions`）已删除。
- native Gemini `/v1beta`、`wire: "gemini"`、`gemini.ts` 已删除；Gemini 统一经
  auth-gateway/pi-native，模型以 `google/...` 出现在 catalog。
- `type: forward` 只允许 `wire: pi-native`，指向 loopback auth-gateway。
- `type: serve` 作为未来 vLLM 设计空间保留；北向没有 OpenAI 面。
- 公网仍是 mTLS + bearer；edge 不持有 provider 凭证。

## 源码结构

```text
src/service.ts                 RelayService { start/health/close }
src/relay/                     edge：createRemoteServer、routes、auth、limits、log、tools-bridge
src/relay/cli.ts               omp-relay CLI：edge/tools/login/auth
src/relay/browser.ts           login 的 VNC xdg-open shim
src/adapters/upstreams/        forward.ts（pi-native）、serve.ts（future）、registry.ts
src/adapters/tools-broker/     loopback 工具 broker + 协议
src/auth/                      omp-auth CLI：broker/gateway/login
src/shared/                    config/types/models
src/egress.ts                  egress gate
```

`omp-relay` 统一通过 `RelayService` 启动 edge/tools；`omp-auth` 是独立二进制，
login/auth 由 relay exec。两者都不在本包里重新实现 broker/gateway/login 业务。

## 构建与测试

```bash
bun test
bun run check:types
bun run build:relay     # -> build/omp-relay
bun run build:auth      # -> build/omp-auth（闭包审计 warning；--strict 可选）
bun run build:local     # relay + auth + native addon 并行构建，最后写 build/build.json
bun run build:local --targets relay        # 只重建 relay
bun run build:local --targets auth --no-addon
```

`build:local` 是本机一键构建入口，所有可上传产物都落在
`packages/remote-models/build/`。relay/auth 各自从 Bun metafile 收集构建输入，
manifest 记录每个输入文件的 sha256；只改 relay 源码时只会重建 relay，auth 产物
及其输入清单保持不变。native addon 独立构建到 `build/native/`，按 native 源码指纹、
addon 版本和 sha256 复用；native 源码脏时强制重建。`packages/natives/native/` 和
`~/.omp/natives/` 不再作为上传来源。

`/remote-models connect` 在上传前读取该 manifest，比对 relay/auth 每个输入文件的
内容 hash、addon 版本/哈希和三个产物的 sha256，因此**未提交的源码改动也会被识别**。
只有 stale target 会传给 `build:local --targets`；构建与 SSH preflight 并行，上传
等待构建完成，失败立即中止。连接目标固定为 linux-x64，**不存在远端构建**。

`omp-auth` 需要 `pi_natives` addon；connect 只接受
`packages/remote-models/build/` 内、版本戳匹配的 addon，不再回退到
`packages/natives/native/` 或用户 `~/.omp`。运行时放在服务 HOME 的
`~/.omp/natives/<pi-natives 版本>/`，由 connect 安装。

## 部署

v7 的 `/remote-models connect` 生成全部配置与 unit。`deploy/profiles/` 是旧版
手工模板（以 connect 为准）；`uk-forward`/`local-loopback` 已改为 pi-native
路由，`volc-serve` 的 `serve` 上游仍作为未来设计空间保留。

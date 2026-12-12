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
bun run build:relay     # -> dist/omp-relay
bun run build:auth      # -> dist/omp-auth（闭包审计 warning；--strict 可选）
```

`omp-auth` 需要 `pi_natives` addon；运行时放在服务 HOME 的
`~/.omp/natives/<pi-natives 版本>/`（19.5.x 起由 `@oh-my-pi/pi-natives` 包版本决定），由 connect 安装。

## 部署

v7 的 `/remote-models connect` 生成全部配置与 unit。`deploy/profiles/` 是旧版
手工模板（以 connect 为准）；`uk-forward`/`local-loopback` 已改为 pi-native
路由，`volc-serve` 的 `serve` 上游仍作为未来设计空间保留。

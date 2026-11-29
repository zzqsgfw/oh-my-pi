# Flicker repro harness（mock LLM，不接真实 API）

用来复现 / 验证：**多 subagent（vibe workers）并行时 TUI main ⇄ worker 来回闪**。

## 组成

| 服务 | 作用 |
|------|------|
| `mock-llm` | 本地 OpenAI 兼容 `/v1/chat/completions`：随机流式吐字；导演轮自动 `vibe_spawn`×N |
| `omp` | 挂本仓库源码 + 宿主机 bun，默认模型 `mock/mock-flicker`，`disabledProviders` 挡真实后端 |

## 最快：宿主机 TUI（推荐看闪烁）

```bash
cd packages/coding-agent/test/flicker-repro
chmod +x scripts/*.sh
./scripts/run-host.sh
```

进 omp 后：

1. `/vibe`
2. 输入：`spawn 4 workers 测闪烁`（mock 见到 `vibe_spawn` 工具会直接并发生成 4 个 worker）
3. 等 workers 都在跑（一直在吐随机字）
4. 点进某个 worker，再点回 main / 切另一个 worker，看是否 **整屏重建闪回**

环境变量（compose / mock）：

- `WORKERS` 默认 4
- `STREAM_SECS` 默认 120（每个 worker 一轮流多久）
- `STREAM_MS` 默认 60（chunk 间隔，越小越容易打满刷新）

## 全容器

```bash
cd packages/coding-agent/test/flicker-repro
docker compose up -d mock-llm
docker compose run --rm -it omp
```

需要本机已有 `python:3.11-slim`、`ubuntu:22.04` 镜像（本 harness 不拉 Docker Hub）。

## 冒烟 mock

```bash
docker compose up -d mock-llm
./scripts/smoke-api.sh
```

## 与代码修复的关系

闪烁根因在 `SessionFocusController`：worker park → `#detachToMain` 时未取消该 id 上 in-flight 的 `focusAgent`，延迟 `ensureLive` 又用 `clearTerminalHistory` 把 worker 盖回 main。
单元测试：`packages/coding-agent/test/session-focus-controller.test.ts`（park-during-focus）。
本 harness 用真实 TUI + 假 API 压同一路径。

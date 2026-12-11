# 容器内自测与热重启前置门禁

状态：Draft（设计稿；`scripts/container-self-test.ts` 尚未实现）  
日期：2026-12-11  
范围：功能接入后，先在 shadow_machine 容器内做可重复自测；通过后再对宿主机单个 OMP 做热重启。目标是避免本机同时跑两份 OMP、避免测试进程污染用户 session，并把“凭感觉热重启”变成“有树指纹和 PASS 标记的可审计前置门禁”。

## 1. 目标与非目标

目标：

- 把「改完直接热重启、出问题再回滚」改成「容器内 preflight 通过后才热重启」。
- 自测覆盖编译/类型、单元/集成、headless provider/工具链路。
- 自测使用临时 `HOME`、临时 `PI_CODING_AGENT_DIR`、临时 cwd、fake provider；不接触用户 `~/.omp`、真实 session 或真实密钥。
- 输出明确的 PASS/FAIL、覆盖层、**HEAD + worktree 指纹**，供 `omp-hot-restart` skill 消费。
- 纯文档变更走轻量 fast path，不强制跑完整链路。

非目标：

- 不在容器内替代宿主机 TUI/剪贴板/浏览器/真实 daemon 测试。
- 不让普通 `bun test` 自动拉起容器或宿主机进程。
- 不把容器自测结果当作完整验收；宿主 E2E 和热重启后验证仍必须做。
- 自测脚本本身不杀进程、不注入按键、不抢焦点、不启动终端。

## 2. 位置、结果与消费者

主入口：

```text
scripts/container-self-test.ts
scripts/container-self-test/        # 可选：fake provider、fixture、辅助模块
```

位置理由：仓库没有顶层 `tests/`；现有测试发现只覆盖 `packages/*/test` 和显式列出的 `.omp/tests/tui.test.ts`。这个脚本要做容器/宿主边界、进程、临时目录和 fake provider 编排，属于 repo 工具，和 `scripts/ci-test-ts.ts` 同级。

结果位置：

- 默认：`~/.omp/preflight/self-test.json`（以运行脚本的 `HOME` 为准）。
- 覆盖：`OMP_SELF_TEST_RESULT` 环境变量，或 `--json <path>`。
- 生产者和 `omp-hot-restart` skill 必须读同一个路径；容器自测默认写容器 `HOME`，skill 默认读容器 `HOME`。宿主侧另跑时用同一个显式路径。
- 失败日志目录：`~/.omp/preflight/logs/<run-id>/`；`--keep` 时保留临时 HOME/agent dir 和完整日志。

Bun 解析顺序：`$BUN_BIN` → `command -v bun` → `$HOST_HOME/.bun/bin/bun`（容器内挂载的宿主 Bun）→ 常见安装路径探针。找不到时以 exit code 2 退出，不静默跳过。

## 3. 树指纹（取代裸 commit）

只记录 `HEAD` 不够：经常在未提交工作区上热重启，而 HEAD 相同不代表测的是当前树。

结果必须包含：

- `head`: `git rev-parse HEAD`
- `worktree`: 对以下内容做 sha256：
  - `git diff HEAD --binary --no-ext-diff`（同时覆盖 staged + unstaged 的已跟踪文件）
  - 按路径排序的未跟踪文件及其内容哈希（`git ls-files --others --exclude-standard`）
  - 空 diff、无未跟踪文件时使用一个稳定的空树哈希
- `changes`: 本次 `--base` 到工作区的变更路径集合（包括未提交和未跟踪），用于决定自测层级。

脚本提供 `--fingerprint` 子模式，只打印同一算法的 `head` 和 `worktree`，供 skill 在热重启前重新计算和比对。skill 必须同时匹配 `head` 和 `worktree`；只匹配 `head` 视为过期结果。

## 4. 分层与触发层级

### L0 静态

- 受影响包的 `bun check`（typecheck/lint）。
- 只在打包/发布相关文件变更时构建受影响二进制；普通源码热重启不强制全量构建。
- 变更新增行的敏感信息扫描：
  - 高置信度私钥/token/证书块 → FAIL；
  - 真实 IP/域名、用户绝对路径 → warning，配 docs/fixtures 白名单，不单独 FAIL；
  - 只扫描本次变更的新增行，不扫描全仓库。

### L1 容器内单元与集成

- 受影响包的单测。
- 不依赖宿主机 X11、keychain、GPU、真实网络服务；这些放 L2/L3。
- fake provider 的 mTLS/Gemini/工具桥测试可作为 headless 集成样例，但只在改动涉及的层级启用。

### L2 容器内 headless OMP

必须做以下隔离后再启动 OMP：

- 临时 `HOME`、`PI_CODING_AGENT_DIR`、`XDG_CONFIG_HOME`、`TMPDIR` 和临时 cwd。
- 直接运行 `bun packages/coding-agent/src/cli.ts`，不要走 `scripts/omp`（它会尝试启动 Docker/gate）。
- 强制绕过 gate：`OMP_GATE=0`；删除 `PI_PROXY`、`PI_PROXY_*`、`OMP_GATE_URL`、`OMP_GATE_PROVIDERS`、`HTTP_PROXY`、`HTTPS_PROXY`、`ALL_PROXY` 及小写变体。
- 禁止加载用户配置/凭证：临时 `HOME` 下没有 `~/.omp`、`~/.config/omp*`、`~/.codex`、`~/.gemini`；测试只使用 fake key/token。
- 网络只允许 loopback；fake provider 在临时端口上运行，记录数字 PID，结束时按 PID 清理。
- 用 `-p` 单轮跑真实 OMP 入口；断言最终输出、上游收到的注入 key、工具调用结果；不得 restore 用户 session。
- 不打印 prompt/token/Authorization/证书/argv/stdout 全文。

L2 只在改动涉及 provider/transport/gate/remote-models/tool bridge 时启用；没有相关改动时不列入 `requiredLayers`，不伪造通过。

### L3 宿主隔离验证（容器外）

- TUI、剪贴板、浏览器 relay、真实 daemon、X11 等只在宿主验证。
- 使用独立 profile/agent dir/临时 cwd；测试进程退出后再做热重启。
- 同一 session 不能同时存在两个 restore 进程。
- L3 不是容器自测脚本的层；由 skill 或用户执行并记录结果。

### L4 热重启后验收

- 由 `omp-hot-restart` skill 在热重启后执行，不属于自测脚本。
- 验证新 PID、session fd、窗口位置/尺寸、active tab、日志无 `Unhandled rejection`/启动失败、环境无 `SSH_*` 泄漏等。
- L4 结果只用于验收，不反过来阻塞已经完成的重启。

### 触发层级

| 变更范围 | 最低要求 |
|---|---|
| 纯 docs/注释/非运行时资源 | docs tier：只生成指纹结果，L0-L2 不强制；`requiredLayers` 为空，`complete=true`，仍写 PASS 结果 |
| 包源码/测试（TS/JS） | L0 + L1 |
| provider/transport/gate/remote-models/tool bridge | L0 + L1 + L2 |
| TUI/终端/daemon/native/browser relay/剪贴板 | L0 + L1 +（可行的 L2）+ L3（宿主） |
| 打包/构建/发布脚本 | L0 + L1 + 受影响二进制构建 |

`--tier auto` 按上面的路径映射决定层级；`--tier <name>` 可覆盖；`--full` 跑完整容器层。L3/L4 是宿主层，不是容器脚本参数；host tier 的结果用 `externalRequired:["L3"]` 标记，是否接受 L3 skip 由 skill/用户在宿主侧明确决定。

## 5. 隔离与安全规则

- 测试只使用 loopback 和临时目录；不开放公网端口。
- fake key/token 只存在临时进程环境；不写入仓库或用户配置。
- 不使用真实 Gemini/OpenAI/Codex 凭证；真实请求另做，且需明确授权。
- 不读取或修改用户 `~/.omp`；容器测试使用容器 `HOME` 和临时 `PI_CODING_AGENT_DIR`。
- 每个进程记录数字 PID，结束时按 PID 清理；禁止 `pkill -f`。
- 测试失败不得自动热重启；失败必须留下日志路径和失败层。
- 输出日志不得包含 prompt、Authorization、证书、token、argv/stdout 全文。
- 容器内不要启动第二个默认 profile 的 OMP；所有测试会话使用临时 profile/agent dir。

## 6. CLI 与输出契约

建议入口：

```bash
bun scripts/container-self-test.ts --changed --base <rev> [--tier auto] [--json <path>]
bun scripts/container-self-test.ts --full
bun scripts/container-self-test.ts --fingerprint
```

参数：

- `--changed`：只覆盖相对 `--base` 的改动；默认要求显式 `--base`，不猜 upstream；必须包含未提交和未跟踪文件。
- `--full`：跑完整容器内层（L0-L2）。
- `--tier <auto|docs|unit|provider|host>`：按第 4 节映射选择最低层级。
- `--json <path>`：结构化结果路径；默认见第 2 节。
- `--keep`：失败时保留临时目录和日志。
- `--fingerprint`：只输出指纹，供 skill 做前置比对。

退出码：

- `0`：本次 tier 要求的容器层全部通过，`complete=true`。
- `1`：有失败。
- `2`：配置/环境不满足（Bun 不可用、临时目录不可写等）。
- `3`：只通过了部分容器层（未来支持显式 skip 容器层时使用），`pass=true` 但 `complete=false`；L3 skip 由 skill 层处理，不占用这个退出码。

JSON 至少包含：

```json
{
  "version": 1,
  "generatedAt": "2026-12-11T00:00:00.000Z",
  "repo": {
    "head": "<sha>",
    "worktree": "<sha256>",
    "dirty": true
  },
  "base": "<rev>",
  "tier": "provider",
  "changes": ["packages/gate/src/host/commands.ts"],
  "requiredLayers": ["L0", "L1", "L2"],
  "externalRequired": [],
  "layers": [
    { "id": "L0", "status": "pass", "commands": [] },
    { "id": "L1", "status": "pass" },
    { "id": "L2", "status": "pass" }
  ],
  "skipped": [],
  "external": ["L4"],
  "pass": true,
  "complete": true,
  "logDir": "~/.omp/preflight/logs/<run-id>"
}
```

`skipped` 只列本次 tier **要求但被显式跳过**的容器层（必须是 `requiredLayers` 的子集）；tier 不要求的层不进 `skipped`。`externalRequired` 列出容器脚本无法执行、但该 tier 需要的宿主层（host tier 为 `["L3"]`，其余为空）；`external` 固定为 `["L4"]`。L4 不参与 `pass/complete`。

最后一行只在 `pass=true && complete=true` 时输出唯一标记：

```text
CONTAINER_SELF_TEST_PASS <head> <worktree>
```

该标记只代表**容器层**通过；若 `externalRequired` 非空（host tier 的 L3），skill 仍必须取得匹配指纹的 L3 证据或用户明确接受 skip，不能凭这个标记直接热重启。

任何**容器层** skip 只输出 `CONTAINER_SELF_TEST_PARTIAL <head> <worktree>`，不得输出 PASS；是否接受由 skill/用户决定。`externalRequired`（如 host tier 的 L3）不改变容器 PASS/PARTIAL，但 skill 必须另行验证；不验证不得热重启。

## 7. 与 omp-hot-restart 的衔接

自测由用户或实现 agent 在容器内运行；`omp-hot-restart` skill 只消费结果，结果缺失时停止，不自行代跑长测试。若后续要 skill 自动代跑，必须先约定一个快速 tier 和超时；v1 不做。

`CONTAINER_SELF_TEST_PASS` 只覆盖容器层；host tier 的 L3 必须由 skill 在宿主侧完成或由用户明确接受 skip。结果里的 `externalRequired` 指明是否存在这个宿主门禁。

热重启前，skill 必须：

1. 用 `--fingerprint`（或同一算法）计算当前 `head` 和 `worktree`。
2. 读取结果文件；缺失、失败、或 `head`/`worktree` 任一不匹配 → 停止，不热重启。
3. 检查 `complete=true` 且 `externalRequired` 已满足：host tier 的 L3 必须有匹配指纹的宿主证据，或用户在本轮明确接受 skip；否则停止并报告。
4. 纯 docs tier 也必须有匹配指纹的结果；没有结果不因“只是文档”自动放行，除非用户在本轮明确说接受无自测。
5. 通过后才执行盘点 PID/窗口/session、SIGTERM 旧 OMP、单实例重启。
6. 重启后按 L4 验收并报告；用户确认正常才算完成。

skill 仍遵守现有硬规则：只在宿主机执行、不注入按键、不动 Claude/用户窗口、同一 session 只保留一个进程。自测脚本永远不负责杀进程或重启。

## 8. 容器能力与边界

- shadow_machine 内可使用宿主机挂载的 Bun/Node 和仓库；Bun 路径由环境或探针解析，不硬编码到源码。
- 容器没有宿主机 X11/TTY/keychain/GPU 和真实 daemon 环境，因此 L3 不能放到容器内冒充通过。
- 原生 addon、平台相关路径、终端协议、浏览器 relay 等，要在宿主验证。
- 容器自测只证明“headless 可构建、可启动、协议链路可用”，不证明 TUI 体验和长期运行稳定。
- 容器内 gate 默认不可用；L2 必须显式绕过，否则测试会打真实 3128 或 dry-run gate，结果不可信。

## 9. 验收清单

- [ ] L0 类型/构建（按 tier）通过。
- [ ] L1 改动包测试通过。
- [ ] L2 fake provider headless 闭环通过（tier 要求时）。
- [ ] 没有真实密钥/公网监听/用户 session 写入。
- [ ] 输出匹配当前 `head + worktree` 的 `CONTAINER_SELF_TEST_PASS`。
- [ ] 宿主隔离层（L3）完成，或有用户明确接受的 skip 记录。
- [ ] 热重启后 L4 session/PID/日志/窗口验收通过。

## 10. 待定

- `--tier auto` 的路径映射表需要用真实目录结构固化。
- 敏感信息扫描白名单需要和 docs/fixtures 一起维护。
- 是否需要把 L3 的部分检查（如 daemon health）脚本化，还是继续由 skill 人工执行。

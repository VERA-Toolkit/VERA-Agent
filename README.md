# VERA-Agent

**VERA 的执行宿主：会话输入、turn/run 状态机与 SSE、只读工具、受控修改与人审证据。**

开发期单机宿主，不是生产服务；只绑 loopback、由 owner 注入的 access file 授权。

## Why this exists

Agent 不是「转发模型输出」：它要把一次任务变成可核事实——会话与输入先落盘、turn/run 可停可续、工具调用有范围许可、修改要有写域与候选 diff、验证与人工决定可追溯。本仓实现 VERA 第一批的 Agent 侧，模型调用统一经过 Router 的受管调用面。

## Quickstart

要求：Go 1.27.4、Git（Bash 环境）。

```bash
bash scripts/check.sh        # gofmt / vet / test / build（GOWORK=off；PG 腿无 DSN 时显式 skip）

# 运行开发宿主（SQLite bootstrap，无需 PostgreSQL）
cat > access.json <<'JSON'
{"subject":"dev:local","scope":"dev:local","expires_at":"2099-01-01T00:00:00Z"}
JSON
VERA_AGENT_SQLITE_PATH="$PWD/agent.db" \
  go run ./cmd/vera-agent-dev --dev-unauthenticated --addr 127.0.0.1:0 \
  --agent-instance dev-1 --access-file "$PWD/access.json"
```

启动日志会打印实际 `http://127.0.0.1:<port>` 与 instance id。

SQLite bootstrap 的启动 DDL 由有限 deadline 约束：默认 `sqlitestore.DefaultBootstrapTimeout`
= 30s（与验收 runner 的 30s 启动发现预算同量级；bootstrap 之后还要完成其余启动，实际可用
余量小于 30s），上限 `sqlitestore.MaxBootstrapTimeout` = 10m；旧实现硬编码 10s，并行负载下
会被误判为启动失败（#417/#423）。超时显式失败：`Open`/`OpenContext` 返回包装
`sqlitestore.ErrBootstrapTimeout` 与 `context.DeadlineExceeded` 的错误，不是无界等待；父 ctx
取消（如 dev 宿主 SIGINT）按取消报错，不会等满 deadline。慢盘/高负载本地开发可用
`VERA_AGENT_SQLITE_BOOTSTRAP_TIMEOUT` 设定另一个**有限**窗口（Go duration；非法值/非正值
启动显式报错并回显原值与原因）；注意验收内 runner 30s 即放弃，>30s 的覆盖只对本机有效：

```bash
VERA_AGENT_SQLITE_BOOTSTRAP_TIMEOUT=45s VERA_AGENT_SQLITE_PATH="$PWD/agent.db" \
  go run ./cmd/vera-agent-dev --dev-unauthenticated --addr 127.0.0.1:0 \
  --agent-instance dev-1 --access-file "$PWD/access.json"
```

该 deadline 只作用于 SQLite bootstrap 打开（`vera-agent-dev` 与 `vera-agent-maintain` 的
SQLite 路径）；P00-01 wire、schema 与 PostgreSQL 生产/验收路径不变。

```bash
curl -sS http://127.0.0.1:<port>/health
# 首次输入创建会话（不需要先传 session id）
curl -sS -X POST http://127.0.0.1:<port>/sessions/inputs \
  -H 'Content-Type: application/json' -H 'X-VERA-Agent-Instance: dev-1' \
  -d '{"contract_version":"agent-session-input-v1","operation_id":"dev-input-1","target":{"mode":"new"},"premise_basis":"dev-basis","content_text":"hello"}'

# 读回本 scope 内该会话已接纳的输入正文（用于渲染用户消息）
curl -sS 'http://127.0.0.1:<port>/sessions/<session_id>/inputs?limit=50' \
  -H 'X-VERA-Agent-Instance: dev-1'
```

## What it does

| 面 | 入口 | 说明 |
|---|---|---|
| P00-01 会话输入 | `/sessions*`、`/lookup` | 首次输入建会话、输入准入/回执/查原、分页会话目录 |
| 会话标题 | `PATCH /sessions/{id}` | 首条输入确定性自动标题、用户显式重命名；标题来源/版本/更新时间随会话行持久化 |
| M1 turn/run | `/runs*` | 显式 turn、SSE 事件流与 Last-Event-ID 续读、Stop、历史读取 |
| M2 只读工具 | 工具 seam | `list_files` / `search_text` / `read_file`，固定 root + 范围许可，零执行越界 |
| M3 受控修改 | `/m3/*` | worktree/写域/候选 diff/前核/固定验证/五类证据/人审决定（仅显式启用） |
| SL1-b 有界 shell | M3 任务 run 工具面 | `shell` 工具：argv 级、一次性 podman 容器、只读根 + 写域挂载；默认不启用，需宿主 grant + 沙箱可用（dev host 用 `--m3-shell-write-domain` / `--m3-shell-backend` 显式启用） |
| 执行权限档位 | M3 任务 run 工具面 | `read-only`/`workspace-write` × `none` × `shared-host`；闭集保留 `allowlist` 但宿主启动期拒绝；所有工具同一判定面、统一 8 类机读拒因、deny/suspend/allow 审计（仅显式启用） |
| 阶段 3 组运行 | `POST /group/runs` | 1 确定性主管 + 2 只读 worker 的同步组运行：组内消息全量入同一外部 trace 子树，plan/steps 写回 `exec` 两张表（仅显式启用 + PostgreSQL） |
| 审计链路 | `internal/signallog` | `signal.signal_log` 只追加写入：全局链哈希、trace_seq、payload 元数据白名单、月度分区 |
| turn 信号链 | `kernel/journal` + `internal/journalaudit`（M1/M2/M3 PostgreSQL）；旧 `internal/runsignals` 仅供 group/非 PG 旧路径/旧单测 | M2/M1 与 M3 任务绑定 run 的 PostgreSQL 路径把 run 事实、终态与审计 outbox 同事务提交进 ExecutionJournal，后台 dispatcher 把 outbox 固化的 Signal 投递到 `signal.signal_log`（输入接纳 → turn 开始 → 每轮 dispatch/reply → 可选 message_completed/context_* → 终态）；投影失败只留 gap，不改终态。同步 `SignalSink` 路径保留给尚未迁移的 group、非 PG 旧路径与旧单测 |
| 持久化 | `internal/store.Backend` + `agent.journal_*` + `agent.cc_*` | PostgreSQL（durable：M1/M2 run 事实与 M3 task/run/case 事实由 ExecutionJournal 拥有，旧读取面与 `agent.cc_*` 域行在同事务派生）或单用户 SQLite bootstrap（run 事实进程内、无 journal，非验收锚） |

模型调用统一走 `internal/managedcall`：P1 准入、dispatch、Stop，只消费 VERA 自己的 SSE 投影，不直连 `/chat/completions`、不持有供方凭据。Router 以结构化 wire code `provider_transport_error` 分类 SSE 响应体读取失败/传输连接失败的 `call.failed`；Agent 的 `terminalFailureReason` 只按该精确 code 映射为同名 bounded reason（`run.failed.reason`/`model.replied.reason`），不读 provider message。HTTP 状态/envelope/content-type 仍为 `provider_error`，`deadline_exceeded`/`stream_truncated`/`stream_incomplete`/`canceled`/`decode_error`/`unsupported_response_field` 等现有分类不变，旧未知 code 仍 fail-closed 为 `provider_failure`。

## Thinking / reasoning effort（SL2-a，默认 disabled）

受信宿主通过环境变量选择每个 run 的不可变 thinking 快照；模型不能自选、抬档或逐轮切换：

| 环境变量 | 取值 | 说明 |
|---|---|---|
| `VERA_AGENT_THINKING_MODE` | 缺省/`disabled`（默认）或 `enabled` | 仅由宿主配置决定；非法值在启动/构造 run 服务时拒绝，不发上游请求 |
| `VERA_AGENT_REASONING_EFFORT` | `enabled` 时必填 `low`/`high`/`max` | `disabled` 时禁止携带；`none`/`medium`/`ultra`/`minimal`/`xhigh`/大小写或空白变体本地拒绝（不依赖供方 400/200） |

- 标题与压缩摘要旁路保持**显式 disabled**（无 tools、不发 effort），不随主运行模式自动开启。
- enabled thinking 只在 **journal-backed（PostgreSQL ExecutionJournal）** 路径可用；legacy Store / SQLite bootstrap 在 `NewService` 即拒绝 enabled。模型必须实现 `runflow.ModelIdentitySource`，绑定非空的 `requested_model` / `protocol`（`openai-chat`）、thinking mode/effort、host 函数工具摘要与 `prompt_version`；journal 路径无模型身份时构造失败。
- 主回合请求发送显式 `thinking.type`；enabled 时携带 `reasoning_effort`。每次 dispatch POST 发送 `X-VERA-Projection-Version: 2`（含 disabled 标题/摘要），Agent 同时接受 v1/v2 payload 并保持严格 unknown-field 拒绝。仅声明宿主 `function` tools；provider server tools（`deepseek_web_search`/`deepseek_read_url`）被本地拒绝（Q12）。
- Router→Agent 内部投影支持独立 `reasoning.delta` 与 completed `reasoning_content` 指针存在语义（present-empty 接受；absent 仅无累计时接受；非空不一致/无 final 仍为协议错）。disabled 下上游注入的 reasoning 与 `reasoning_tokens` 被丢弃且不持久化/不泄露。usage 全部为指针字段：缺失为 unknown、显式 0 保留、断流/失败为 unsettled，`reasoning_tokens` 只作 completion breakdown 不重复计。`aborted`/`insufficient_system_resource` 映射为明确未完成；中断事件上已报告的 usage、model/served/fingerprint、非结算本地估价被保留；未知响应字段以 `unsupported_response_field` 显式失败。
- 受控模型历史只写入非 wire 的 journal fact-plane（`model.replied` 的受控字段；AuditSpec/signallog 白名单不变）：每轮 assistant `reasoning_content`、`content`、原始 `tool_calls`、finish/usage/served/fingerprint 与 binding。reasoning 的指针存在语义被原样保存：provider 返回的 present-empty（显式 `""`）写 `reasoning_state=present` + `reasoning_content=""`，读取保持 present+空串，不被改写为 absent；非工具最终轮允许保留 present-empty。只有 `genErr==nil` 且 finish 与工具调用形状匹配的完整成功回复写 `history_status=complete`；失败/中断/未完成轮及 enabled tool 轮缺非空 provider reasoning 的回复标 `incomplete`/仅在可回放意义上不可用（仍保留诊断事实）。`ReadModelHistory`/`BuildModelHistory` 纯读重建；`VerifyBinding`/`ToolBatches`/chat replay 对空/未绑定/legacy/非完整轮、工具调用与结果不配对（ID/tool/重复/缺失/多余）、binding 不符或 enabled tool 轮缺非空 provider reasoning 一律 fail-closed（present-empty 工具轮不满足非空要求，拒绝回放且零工具执行）。旧数据标 legacy/unavailable，不回填。自动压缩对 enabled/reasoning-bearing 链路跳过，`NewContextSnapshot` 拒绝 reasoning-bearing batch，保持 v1 snapshot 编码/hash 不变。带已验证 Router 未知字段诊断的模型失败（如 `unsupported_response_field`、带诊断的中断终态）在 `model.replied` 上额外携带可选、有界的 `diagnostics`（最多 16 条，每条仅 `{path,length,sha256}`；`ModelRound.Diagnostics` 可读回）：**仅 fact-plane**，`FactModelReplied.FactKeys` 收录而 `AuditSpec.Keys` 不变，因此不进 `signal_log`/`run_events`/Client wire；原始响应值/内部 cause 永不存储，旧的无该字段事实保持兼容，`BuildModelHistory` 与 failed-tail 严格解析同样校验该可选字段，非法/超限/未知嵌套字段一律 fail-closed。

每个 managed 模型回合的 Chat `messages` 都以一条固定的基线 system prompt 开头（`systemPromptV1`；M1 与 M2 工具多轮都是首条且每条请求仅一条，tool 轮不重复插入），其后才是已准入的 user 文本与历史 tool 回合。该基线文本是版本化常量，不由准入输入、环境变量或用户文本拼接，也不随会话变化；按 ADR-035 它属于结构性种子，变更走「人类批准 + 评审过的 git 提交」慢通道，不是运行时可配置项。基线约束：VERA 本地开发助手身份、精确简洁可执行、允许 Markdown、没有对应 tool result 不得声称执行过工具或改过文件、不知道或不可用就直说、不泄露凭据/私有路径、不越过权限与沙箱边界。工具政策：只使用本次请求显式声明的工具；请求没有 tools 时 prompt 明写本 turn 无工具，不允许声称能调用或已经调用了任何工具；工具结果/拒因由宿主注入，权限与沙箱由宿主强制，不靠模型声明。请求声明了工具时，system prompt 末尾附一段由同一 `ToolDefinition` 注册表生成的 name + 单行 description 摘要（不复制 schema，仍以 `tools` 数组为权威）。

## 最小 run 恢复与显式续跑（C4，M3 + PostgreSQL）

- 启动顺序：新 owner 取得 access-scope fence 后先经现有 `RecoverOpen` 把旧 epoch 活跃 run 落为 terminal `unknown(reason=interrupted)`（旧流不改写、旧 `owner_epoch` 不变），再在 `NewHandler` 内 journal replay 之后、开始服务之前执行同步 recovery pass。
- recovery pass 只读回放出的 open task：按 `task.opened` 持久化的 `worktree_dir` / `run_session_id`，经 `m3workspace.Host.Reattach` 严格校验并重新绑定既有 detached linked worktree（路径解析后位于 host base 内、已注册为该 target repo 的 linked worktree、非主 worktree、HEAD==resolved baseline、detached、非空 write-set digest 匹配）——不创建、不删除、不修改 worktree；随后以当前 epoch 的 continuation case stream/trace + 持久化 run session 重建 task-bound run host（`M3HostConfig.Thinking` 为受信 thinking 配置接线），并对 running gate 的已终态 latest run 按既有 `EndRun` 映射对账。`Start` 已提交但 `BeginTurn` 未执行的孤立 run 经 `journal.List(scope, run_session)` 按 `journal.Cursor` 分页遍历该 session 的全部 run 流（页大小 100、最多 64 页）确定真正 newest 后发现，受控地 `BeginTurn`+`EndRun` 绑定到 task/gate（不自动创建/执行 successor）。只接受严格新于 `LatestRunID` 当前 stream 的 run（task 尚无 LatestRunID 时以 `task.opened` 时间为界），绝不允许旧 run 回退替换 `LatestRunID`；超过扫描上限或游标不前进时 fail-closed `orphan_run_scan_bound`/恢复不可用，不猜。
- 不可恢复（locator/session 缺失、worktree 缺失/HEAD 变/非 detached/非 linked/路径越界/target repo 或 tiers 不符、gate run 读失败等）只记进程内有界 `recovery_unavailable` 原因：不 `Abandon`、不写 `task.closed`、不删/不新建；`GET /m3/tasks/{id}` 返回 `503 {"outcome":"gap","gap":{"reason":"recovery_unavailable","detail":"<bounded>"}}`；可恢复 task 返回 `200 found` 且读取无 durable 副作用。显式 Close/retire 仍可清理。
- 显式续跑：`POST /m3/tasks/{task_id}/runs/{run_id}/continue`，body 仅 `{"operation_id":"..."}`（需配置 precheck reviewer，否则 `503 precheck_reviewer_not_configured`；scope/access 同 `/turns`）。入口先走 replay 查找：已提交 successor 的同 operation 重试返回 `200 replayed` 同一 successor（参数 session/input operation/request operation/fromRun 不一致为 `409 operation_mismatch`）；若 task 的 `LatestRunID` 已推进到更新的 run（例如 successor 之后又成功开始了一个 `/turns`），迟到的同 operation 重试返回 `409 not_latest_run` 而不 replay 旧 successor（`TestJournalPGM3ContinueLateReplayAfterNewerRun` 固定该合同）；新 operation 要求 `run_id == task.LatestRunID`。对 terminal failed 前驱，M3 handler 还要求 task gate 为 `run_failed`：watcher 尚未 `EndRun(failed)` 而 gate 仍 running 时新 operation 返回有界 `409 run_in_progress`（不做隐式 EndRun 对账、不自动继续），其它 gate（`awaiting_review`/`run_unknown`/`run_stopped` 等）返回 `409 not_continuable`；旧 `unknown(interrupted)` 的 gate 行为不变。latest-only 与 gate 检查是 M3 devhttp handler 的准入不变量，**不是 kernel `runflow.ContinueTurn` 强制的不变量**（kernel 不接收 task/LatestRunID）。提交前再次完整 `Reattach` 校验 worktree（启动后 HEAD 被移动等仍 fail-closed 返回 `recovery_unavailable`）。每个 run 的 gate watcher 经 `m3RunHost.watchRunOnce` 仅注册一条 goroutine，replay/重复请求不重复启动（`EndRun` 自身也幂等）。
- 续跑校验（全部失败即拒绝，零新 run 流/零模型调用/零工具执行）：前驱链每段只能是两种 terminal 干净检查点之一——旧 epoch 的 `unknown(reason=interrupted)`（原 C4 规则不变，须 `owner_epoch < 当前 E`）或终态 failed 且 `run.failed.reason == provider_transport_error`（DR-01 编译期封闭 allowlist，仅此一个原因；`provider_error`/`deadline_exceeded`/`stream_truncated`/`incomplete`/`canceled`/`decode_error`/`aborted`/`unsupported_response_field` 等一律 `not_continuable`）。失败段允许 `owner_epoch <= E`（同一当前 epoch 的 failed 可显式续跑，也支持 failed(E)→successor(E)→failed(E)→successor(E) 链式；successor 永远用当前 E 写新流）。失败段从最后一条 `model.dispatched` D 到末 fact 必须是严格白名单尾：恰一 D、恰一 `model.replied` R，D 后 R 前仅 `message.delta`，R 后仅可选一条 `message.completed`，末尾 `run.failed`；禁止 tool intent/settled/batch、run.stopping、context.*、额外 D/R、message.started 或其它 kind。D 与 R 的 raw payload 严格存在性/类型校验：D 的 attempt 与 binding 必须显式存在且等于预期/当前 binding；R 必须显式 `history_schema=vera.model-history/v1`、`history_status=incomplete`、`status=failed`、`reason==run.failed.reason`、完整合法且与 input/当前一致的 binding、合法 round/attempt（`round==attempt-1`，attempt 等于累计 accepted 基数+1）、`message_id==stream.MessageID`、`tool_calls` 缺失或空数组（非空/错类型拒绝）、`finish_reason` 为空串、`usage_status` 为合法枚举且与 `usage` 一致（reported 必有对象，unknown/unsettled 不得带 usage）；未知字段/缺字段/legacy/错类型一律拒。失败尾之前的每条 accepted 轮必须是 `received`+`history_status=complete`、`reason=""`、`finish_reason=tool_calls`、非空 tool_calls 与配对 settled batch（`validateCleanRound` 语义），attempt/round 按累计 accepted 连续，batch ID 流内/跨段唯一、tool pairing 完整；不接受 `stop` final 轮进入 accepted 前缀。零 accepted 轮允许（DR-04，仍是恰一失败 R，不是零 `model.replied`；不复用 `zeroRoundPreDispatch`，不对空 accepted 调 `VerifyBinding`/`ToolBatches`），此时只校验完整 `input.accepted` controlled binding/当前 binding 且无任何 tool intent/settled/batch 事实。失败 attempt 的 partial content/推理/工具片段只留旧流诊断，绝不进入 successor 历史/下一请求；旧流 facts 逐字节不改写。受控 `model.replied` accepted 历史完整（enabled 需非空 provider reasoning，disabled 不带 reasoning）、`input.accepted` 持久化正文与 binding（model/protocol/thinking/effort/tool definitions digest/prompt version/binding digest）与当前 host 全等。`run.resumed` lineage 在原有 from run/stream/terminal seq/rounds/checkpoint digest/binding digest 七键上新增可选 `resume_reason`（封闭值 `interrupted` 或缺省、`provider_transport_error`；缺省按 interrupted 兼容）与 `lineage_attempt`（root=1、successor=前缀段数+1，区别于 `model.replied.attempt`；缺省按位置兼容；存在时必须等于该位置）。两者已加入 `FactRunResumed.FactKeys` 与 `registry.validateRunResumedSemantics` 范围校验（`lineage_attempt` 1..16），仍 `Audit=nil`。`from_rounds` 用累计 accepted rounds（失败轮不计），`from_terminal_seq` 指向紧前 terminal fact（failed 时为 `run.failed` seq）；checkpoint digest 仍覆盖整段全部已提交 facts（含诊断尾）。每段 input text/binding 等同 root/当前 host，`OwnerEpoch` 超出当前 fence 拒绝，`unknown(interrupted)` 仍要求严格旧 epoch。写前深度检查（C12/MF-2）：`ContinueTurn`/`startSuccessor` 在任何写入前若已有 ≥16 段（`maxLineageDepth`）**零写入**拒绝 `history_bounds_exceeded`（15 段可续为第 16 段；16 段拒造第 17 段；17 段 fixture 在 `loadLineage` 有界读即被拒）。封闭冲突原因：`not_continuable / unclean_checkpoint / binding_mismatch / legacy_history_unavailable / history_corrupt / history_bounds_exceeded / operation_mismatch / not_latest_run / run_in_progress`。
- lineage 读取真正有界：要求 journal adapter 提供 `FactsPage(after, limit, maxBytes)`（PostgreSQL 先只读 fact 元数据与 `octet_length`，页字节超限在传输 payload 前返回 `ErrTooLarge`）；总 facts ≤4096、轮数 ≤256、payload+evidence 总字节 ≤32 MiB（PostgreSQL 页预算与内核消费预算两侧都计 payload 与 evidence 字节），超界 `history_bounds_exceeded`；无 bounded seam 的 adapter fail-closed。
- successor：同 transaction `input.accepted`（原文+binding）+ `run.started` + `run.resumed`（新写事实总是显式带 `resume_reason` 与 `lineage_attempt`）写入当前 fence epoch 的新 run 流（新 run/turn/message id；同 session/input/binding；trace 使用当前 epoch task case trace `T_E`——同 epoch 内与旧 run 共用该 task trace，跨 epoch 为新续流 trace）；`ContinueTurn` 提交后**不立即执行**，handler 先 `BeginTurn` 绑定 task gate/LatestRunID（从 terminal gate 以新 run_id 进入 running，旧 gate fact 保留、不改写），再 `ActivateContinuedRun` 启动执行；`BeginTurn` 失败或崩溃不会让 successor 提前调用模型。failed 前驱续跑后 task 保持 `open`，不写 `task.closed`。同 predecessor 至多一个 successor：进程内 per-predecessor lock + journal `Start` 事务内 advisory lock 与已提交 `run.resumed.from_stream_id` 检查（再犯 `ErrAlreadyContinued`→冲突）。Start 后 BeginTurn 前崩溃：新 epoch `RecoverOpen` 把旧 epoch turn-started successor 标 `unknown(interrupted)`，`m3ReconcileRecoveredOrphans` 只 `BeginTurn`+`EndRun(RunEndUnknown)` 绑定为 gate `run_unknown`，不自动执行/激活；同 operation replay 只返回这个已终止 `unknown`，必须用新 operation_id 显式 continue 才产生下一流。
- 下一轮模型请求从累计 round 数继续并携带全部前驱 `ToolBatches`（assistant `content`、原文 `reasoning_content`、完整原始 `tool_calls` 与按序配对 tool results）；工具轮预算按前驱已消耗 executed/refused 轮数继续，不重置。恢复/续跑不执行工具、不调用模型（保留的第一次模型调用由成功 bind gate 后的激活触发）；续跑后每次工具预检/动作准入仍现场 `Authorize` 当前 capability authority，旧 `policy.decision`/allow 只是历史证据。
- 失败显式续跑（断网重试方案 A，不自动）：仅由显式 `continue` 触发；启动/恢复/孤儿对账/失败 watcher **绝不自动创建或激活** successor（无退避、无自动 operation_id、无自动重试上限/预算；B「bounded automatic retry」另立设计，本实现不预埋自动行为）。失败 attempt 的 usage 原样保留（`unsettled`/`unknown`/已 reported 的 `usage` 不合并、不零填、不结算）；successor 每轮 usage 记在自己的新流 `model.replied`，不把重试成功 usage 当作逻辑 run 的唯一总成本。续跑后新工具仍走当前 capability `Authorize`（旧 allow/decision 不复活；撤销/拒绝 → 零执行，已由 `TestJournalPGM3FailedContinueReauthorizesNewToolWithCurrentAuthority` 覆盖），已 settled 的旧工具永不重放。
- 恢复/续跑测试（真实 PG + 真实 git worktree，本地 PG 门禁 exact-PASS）：`TestJournalPGM3RecoveryContinueAfterRestart`（含同 op replay）、`TestJournalPGM3RecoveryUnavailableWithoutAbandon`、`TestJournalPGM3ContinueRejectsUncleanCheckpoint`、`TestJournalPGM3ContinueRejectsBindingMismatch`、`TestJournalPGM3RecoveryReconcilesOrphanSuccessor`、`TestJournalPGM3ContinueKernelConcurrencyAndReplayParameters`、`TestJournalPGM3ContinueRevalidatesWorktree`、`TestJournalPGM3ContinueRequiresReviewer`、`TestJournalPGM3ContinueRejectsRequestedModelMismatch`、`TestJournalPGM3RecoveryIgnoresOldRunsBeyondFirstPage`（101 条旧 failed run 流不被误判 orphan/误换绑 LatestRunID 与 gate）、`TestJournalPGM3ContinueLateReplayAfterNewerRun`；方案 A 新增真实 PG 腿 `TestJournalPGM3FailedContinueAcceptedPrefix`（同进程/同 epoch，accepted 工具轮+reasoning+partial 尾、旧流字节不变、旧工具零重放、新工具重新 Authorize、usage 独立、同 op replay、不同 op/新 turn 后 not_latest_run）、`TestJournalPGM3FailedContinueZeroAccepted`（零 accepted + partial delta/completed、successor roundBase=0 无历史）、`TestJournalPGM3FailedContinueNewEpoch`（跨 epoch/恢复不自动续跑、仅显式 continue 建 successor 且新 trace）、`TestJournalPGM3FailedContinueSameEpochChain`（同 E 链式、lineage_attempt 递增、失败轮不计 accepted/预算）、`TestJournalPGM3FailedContinueRevalidatesWorktree`、`TestJournalPGM3FailedContinueRejectsBindingMismatch`、`TestJournalPGM3FailedContinueReauthorizesNewToolWithCurrentAuthority`、`TestJournalPGM3FailedContinueOrphanRestartWindow`（Start→BeginTurn 崩溃窗口：重启标 unknown、只绑 gate run_unknown、不自动执行；同 op replay 返回已终止 unknown；新 op 才继续）、`TestJournalPGM3FailedContinueGateAdmission`（真实 PG/HTTP：failed 前驱 latest 且 gate 仍 running → `409 run_in_progress`、gate 为 terminal `run_unknown` → `409 not_continuable`，两臂均零新 run 流/零模型调用/旧失败流不变/task 保持 open）；内核单测 `TestFailedContinueAcceptedPrefixAndLineage`、`TestFailedContinueRejections`（失败尾白名单/raw 严格/legacy/accepted stop/半 settle/重复 batch/attempt 不连续/epoch 等逐项拒绝；每个拒绝臂都断言命中的具体错误分支文本，附加 fact 一律插入 run.failed 之前的目标 prefix/tail 而不是末尾）、`TestLocateFailedTailRejectsForbiddenKinds`（直接驱动 failed-tail 白名单：tool_call.intent/settled、tool_batch.settled、context.*、message.started、R 后 delta、第二个/前置于 R 的 message.completed、额外 D 等逐项命中默认拒绝或对应分支）、`TestFailedAcceptedPrefixZeroRejectsToolFacts`（零 accepted 分支：prefix 中的 intent/settled/batch/D/D+R 直接命中零 accepted tool-fact 拒绝）、`TestValidateAcceptedPrefixRoundsTargetBranches`（直接驱动 accepted 前缀校验：stop final、attempt 不连续、incomplete、非空 reason）、`TestFailedContinueDepthBounds`（15/16/17）、`TestRetryableFailureAllowlistClosed`、`TestFailedContinuePreservesReportedUsage`（直接断言失败 R 的 reported usage 对象与 token 保留、无零填/未上报字段）、`TestFailedContinueRejectsRepeatedBatchAcrossSegments`、`TestFailedContinueLegacyResumedKeysCompatibility`；handler 单测 `TestM3ContinuePreconditionsFailedGateMatrix`；managedcall 单测 `TestReadDispatchStreamProviderTransportErrorClassification`、`TestTerminalFailureReasonClosedTransportOnly`；既有 `TestValidateCleanCheckpointRefusalClasses`、`TestLoadLineageFactAndByteBudgets`；PG bounded read `TestJournalPGFactsPageBoundedRead`；worktree 安全 `TestReattachValidPreservesWorktree`、`TestReattachRejectsInvalidLocator`、`TestReattachRejectsMainWorktreeAndRemoveGuard`。
- 残余/不支持：M2/group/SQLite/FileStore/MemoryStore、跨 user-turn 历史装配、Client/UI reasoning 展示不做；真实 provider 断网后验（方案 A 的 R 层）未在本切片运行，不在本仓做真实 provider/key/网络调用；`StartTurn`（普通 `/turns`）仍是历史 Start→BeginTurn 窗口（continue 已改为先绑定 gate 再激活）；Continue 只接受 task 的 `LatestRunID`（孤立 run 需先经恢复对账成为 LatestRunID）；B（自动重试/退避/自动预算）未实现，A 不提供自动执行入口。

## 会话输入读写（caller's own input）

输入准入（`POST /sessions/inputs`、`POST /sessions/{id}/inputs`）把 inline 正文持久化到 `agent.inputs`，但回执与 `/lookup` 只给摘要（`sha256`）与长度，不反射正文。需要显示用户原话的消费方（client 会话渲染）用**只读**的 `GET /sessions/{session_id}/inputs` 读回**本 scope 内、属于该会话**的已接纳输入：

| 项 | 承诺 |
|---|---|
| 授权 | 复用每个请求重新读取的 access file scope；先按可信 scope 校验会话存在，再读输入。未知会话与跨 scope 会话都返回同一个 `200 gap/unknown/record`，响应里没有 `inputs`，不泄漏存在性或正文 |
| 页 | `limit` 可选、`[1,200]`、默认 50；按接纳时间升序（`accepted_at`，同时刻按存储身份稳定排序）；`has_more` 表示页外仍有更新输入 |
| 项字段 | `operation_id`（调用方原始 id）、`state`（live 已接纳事实为 `accepted`）、`created_at`（接纳时间，RFC3339Nano）、`content` |
| body | `content.kind="body"` + `text`；单条上限 8 KiB（`sessioninput.MaxInputContentBytes`）。超限时 `truncated=true`、`length` 为原文字节数，`text` 是合法 UTF-8 前缀（不静默丢、不在 rune 中间截断） |
| reference | `content.kind="reference"` + `ref`；只回引用，不解析、不检查可用性、不取正文 |
| 不返回 | 其他 scope 的输入；未接纳的草稿（本仓没有草稿面）；maintenance 标记 expired 的墓碑正文 |
| 失败 | 存储读取失败/不可用 → `503 unknown/storage`，**不**返回空列表冒充成功 |
| 副作用 | 严格只读：零模型调用、零工具调用、不写 `signal.signal_log`，正文不进日志/trace |

响应形状（`outcome=listed`）：

```json
{
  "outcome": "listed",
  "has_more": false,
  "inputs": [
    {
      "operation_id": "dev-input-1",
      "state": "accepted",
      "created_at": "2026-12-13T10:00:00Z",
      "content": {"kind": "body", "text": "hello", "length": 5}
    }
  ]
}
```

PostgreSQL 与 SQLite bootstrap 两条路径实现同一读取面（bootstrap 仍只是开发期单用户后备，不是验收锚）。单条正文上限是 Go 侧读取边界，不是新的冻结合同值；`state` 目前只出现 `accepted`，因为读取面只列 live 已接纳事实。读取面的内联正文分支用 `content.kind="body"`；输入回执仍按既有 P00-01 词汇返回 `content.kind="text"` + `digest`/`length`（回执给摘要、读取面给正文），两者不是同一个 wire 值，消费方不要混用。

## 会话标题（自动标题与显式重命名）

会话标题可变，且由**确定性规则**生成，全程零模型调用：

| 项 | 承诺 |
|---|---|
| 首条输入自动标题 | `POST /sessions/inputs`（`target.mode="new"`）在同一事务里按输入正文生成标题：取第一个非空行，截到首句（拉丁 `.!?` 后接空白或行尾；CJK `。！？` 直接截断），折叠空白、去掉控制字符，按 **code point** 截断到 60；首个句点后接空白/行尾才算句界，`server.go`、`3.14` 不会被误切。空/纯空白/仅 reference 的输入回退 `Session <8hex>`。来源记为 `auto`，版本 0 |
| 显式重命名 | `PATCH /sessions/{id}`，body `{"title":"...","expected_version":<int,可选>}`。成功返回 `200 outcome=renamed` 与更新后的 session（`session_id`/`title`/`title_source`/`title_version`/`title_updated_at`/`created_at`） |
| 校验 | 标题去首尾空白后必须 1–80 个 **Unicode code point**、无控制字符（拒绝 `\n`/`\r`/`\t`/NUL 等）；空/超长/非法 → 既有 `400 invalid` 分支，不写库。多字节标题按字符计数，不按字节 |
| 授权 | 复用每请求重读的 access file scope；先由 access verifier 授权，再按可信 scope 更新。未知会话与跨 scope 会话都返回同一个 `200 gap/unknown/record`，不泄漏存在性；成功写入 `title_source=user` 且 `title_version+1` |
| 版本/CAS | `title_version` 从 0 起，每次标题变更在**同一条 UPDATE** 里原子加一；`expected_version` 是可选比较交换前置条件，必须是 **int32 非负整数**（库列就是 32 位）：负数、超出 int32 或非整数在解析层直接返回 `400 invalid/invalid_expected_version`，不会分别变成 PG 类型错误（503）与 SQLite 不匹配（409）。合法但不匹配返回 `409 conflict/title_version_mismatch` 且不写库；省略即无条件更新 |
| 持久化 | PG 迁移 v9 / SQLite bootstrap v3 增加 `title_source`（`server`/`auto`/`llm`/`user`）、`title_version`、`title_updated_at`；既有行回填 `server`/0、更新时间取 `created_at`。SQLite 旧文件在下次打开时就地补列，不重建库 |
| 未做/依赖 | 确定性自动标题路径不调用模型；LLM 标题需显式 `--title-llm` 开启（见下节）。既有 GET/list/receipt 形状不变，标题元数据只在 PATCH 响应返回。**标题值合同已变**：首条输入不再产生 `Session <8hex>`；P00-01 的 title 夹具（5 处）、`docs/specs/p00-01-http-contract.md` 的 title 句与 acceptance hash 基线已随主仓合同变更完成 re-pin，agent gitlink 已 bump；本仓合并后只需主仓 bump agent gitlink |

### LLM 标题（可选，默认关闭）

首条输入受理后可以**异步**用模型生成一个 3–8 词标题。默认关闭的原因：既有 M1/acceptance 证据断言 `model_calls=0`，而真实标题调用是一次模型调用，且需要 owner 注入 Router 配置；保持默认关闭让旧证据继续有效，模型调用始终是显式选择。开启示例：

```bash
VERA_AGENT_ROUTER_BASE_URL='http://127.0.0.1:8080' \
VERA_AGENT_ROUTER_CREDENTIAL='dev-credential-id' \
VERA_AGENT_ROUTER_MODEL='deepseek-flash' \
  go run ./cmd/vera-agent-dev --dev-unauthenticated --addr 127.0.0.1:0 \
  --agent-instance dev-1 --access-file "$PWD/access.json" --title-llm
```

| 项 | 承诺 |
|---|---|
| 触发 | 仅 `POST /sessions/inputs`（`target.mode="new"`）的**新受理**首条输入；replay 与既有会话输入不触发。调度在受理之后异步进行，受理与 HTTP 响应从不等待模型 |
| 前置 | 生成前重读会话：`title_source=user` 直接跳过。用户并发改名优先：写回用读取时的 `title_version` 做 CAS，版本不匹配即放弃，不覆盖用户标题 |
| 输出清洗 | 取首个清理后非空行；去控制字符、折叠空白、去首尾引号（含中文引号）与 `Title:`/`标题：` 前缀；1–60 code point（超出截断）；空输出保留原标题 |
| 失败 | 超时、预算/模型错误、空标题、存储错误都只保留原标题，不重试、不轰炸 |
| 单飞/防抖 | 同一会话同一时刻最多一个生成尝试；compaction 刷新另有最小间隔（默认 30s，可配置）防抖 |
| 记录 | 成功写 `title_source=llm` 并 `title_version+1`；审计行含 session、model、prompt/completion/total tokens，**不含用户正文**。开启时该次调用计入 `/health` 的 `model_calls`（默认关闭时保持 0） |
| 调用面 | 复用 `VERA_AGENT_ROUTER_BASE_URL/CREDENTIAL/MODEL` 与 managed-call 适配器，不新增 provider 凭据；`--title-llm` 缺 Router 配置时启动失败（fail-closed），不静默降级 |
| compaction seam | `titlegen.SessionCompacted` + `titlegen.CompactionObserver` 已定义并由单测覆盖；可供 compaction 实现调用，但 dev host 尚未把新的 compaction 触发接到该 observer（自动标题刷新目前仍不会发生）。未来接线后刷新输入只用 summary，不读会话全文 |

### 上下文压缩（可替换组件，默认关闭）

`components/compaction/` 是第一个按「可替换组件」目录落地的实现；内核只保留最小接缝与不变量（`kernel/runflow/compaction.go`）。接缝输入是**冻结上下文快照**（模型可见的 admitted prompt + 已结算的成对工具调用/结果、治理版本、prefix hash、字节大小），输出是**派生段**（稳定 id、分量实现名/版本、锚定 prefix hash、摘要文本、受管调用 accounting）。原文永不改写：派生段只作为 `context.compacted` 事件追加在 `message.completed` 之后、终态事件之前；compaction 失败只追加 `context.compaction_failed`（有界 reason，无 segment），不伪造成功，也不改写 turn 终态。

默认装配**不注入** Compaction 配置：不建快照、不调用 compactor、不增加模型调用。显式开启需要同时给出实现与正数字节阈值（不发明默认阈值；字节数是确定性的预算代理，不是 provider token 计数）：

```bash
# llm-summary-v0：经既有 Router 受管调用生成摘要（需要 VERA_AGENT_ROUTER_* 配置，缺失则启动失败）
go run ./cmd/vera-agent-dev ... --compaction=llm-summary-v0 --compaction-threshold-bytes 32768
# noop：可替换实现，不产生派生段、零模型调用（仍受同一触发/阈值约束）
go run ./cmd/vera-agent-dev ... --compaction=noop --compaction-threshold-bytes 32768
```

| 项 | 承诺 |
|---|---|
| 内建实现 | `llm-summary-v0`（`components/compaction`，经 `managedcall.GenerateSummary`：一次受管调用 = 一次 P1 admission + 一次 dispatch 同一 envelope；无工具声明；不重试/不降级）与 `noop`（无调用、无派生段）。没有外部注册/init 注册，装配层按名字显式选择；启动日志由选中的组件 `Descriptor()` 生成（name/version/`derives_segment`/`managed_model_call`/`env=dev-host`/阈值），缺 descriptor 拒绝装配 |
| 触发 | 仅在成功完成的 turn 上、快照字节数**超过**阈值时触发；同一会话内最多触发一次（失败也不自动重试），一次触发最多一次受管调用。该「一次」是**持久事实**：触发前扫描 Store 中该 scope/session 全部 turns 的事件，只要已有 `context.compacted` 或 `context.compaction_failed` 就不再触发——重建 Service/同 Store 重启后仍成立，不再使用有界的进程内会话集合；进程内互斥锁只负责把「检查→调用→追加」串行化 |
| 失败 | 受管调用失败/unknown、摘要 `finish_reason != stop`（如 `length`/`content_filter`，有界 reason `summary_finish_reason_*`）、摘要返回 tool_calls（`summary_tool_calls_not_allowed`）、空摘要、超长摘要、非法派生段（id 非稳定、prefix hash 不匹配、快照被改动）都只产生 `context.compaction_failed`，不产生 `context.compacted`，也不追加派生段；普通 turn/title 的既有 finish_reason 行为未改 |
| 可观测/模型可见 | `context.compacted` 事件携带派生段与 accounting（model、provider usage、Router `knowledge.cost` 状态、非结算的本地估价）；缺失的 usage 为 `null`、缺失估价为 `null`、cost 状态原样保留（如 `unknown`），**不补零**。同会话后续 turn 开始时，Service 从 Store 的 `context.compacted` 事件按历史顺序恢复派生段并放入 `GenerateRequest.DerivedSegments`；`internal/managedcall` 保持 baseline system、原 user 输入与原工具批次的顺序和字节不变（规则：只追加、不重排旧前缀），再把派生段追加为明确标注的 assistant-role `[compaction note ...]`（声明非 system 指令、非用户授权、非工具结果）；无派生段时请求字节不变。开启 `llm-summary-v0` 时该次调用计入 `/health` 的 `model_calls`；`noop` 不计。PG 路径的 signal trace 额外追加 `context_compacted`/`context_compaction_failed`（受控元数据：session_id、turn_id、kind/model、digest/length、已知 token 数、耗时、有界 reason；绝不含摘要正文） |
| 限制 | 触发点的「模型可见序列」仍是单 turn 的 admitted prompt + 工具回合（M1 尚无跨 turn 会话历史装配）；派生段只增不改原文/工具批次，不替代或删除旧批次；SQLite bootstrap 的 run 事件保持进程内（无 signal sink），跨进程持久事实与 signal_log 由 PostgreSQL 腿验证；若进程在受管摘要调用后、追加事件前崩溃，持久事实尚不存在，后续可能再次触发（无法用单次事件提交覆盖外部模型调用） |

## PostgreSQL-gated tests

普通 `bash scripts/check.sh` 不连数据库：PG 测试在无 DSN 时**显式 SKIP**（用例以 `SKIP (PostgreSQL integration): VERA_TEST_PG_DSN is not set ...` 跳过；非 `-v` 运行不逐条打印，`-v` 或定向运行可见）。`scripts/check.sh` 末行也会说明本次是否有 DSN；SKIP 不是 PASS。

GitHub Actions 不再运行代码 CI，本地 CI 是唯一权威。完整本地门禁（`bash scripts/check.sh` 带真实 `VERA_TEST_PG_DSN`，以及受限 app role 的 `VERA_TEST_PG_APP_DSN`）在一次性本地 `postgres:16-alpine` 实例上迁移 schema、建受限 app role，然后真跑 PG 腿；无 DSN 的 `bash scripts/check.sh` 保持显式 SKIP、不是验收证据。

| 变量 | 用途 |
|---|---|
| `VERA_TEST_PG_DSN` | admin/owner DSN：迁移、建表与维护写（如 expire）；一次性本地 PG 实例中为超级用户 |
| `VERA_TEST_PG_APP_DSN` | 受限 app role DSN（非超级用户，HTTP 面 `TestDevHTTPAgainstPostgres` 与 journal 授权探针 `TestJournalPGAppRoleGrants` 使用）：准入事实只 `SELECT/INSERT`（expire 的 `UPDATE agent.inputs` 会 permission denied，仍是 admin 动作）；M1 运行期只对 `agent.turns`/`agent.messages` 有 `UPDATE`；ExecutionJournal 的 `journal_facts`/`journal_ops` 只 `SELECT/INSERT`（无 `UPDATE`/`DELETE`），`journal_streams`/`journal_traces`/`journal_outbox`/`journal_owners` 允许受控 `INSERT/UPDATE`；EJ-3 的 `cc_tasks`/`cc_review_bindings` 允许受控 `INSERT/UPDATE`、`cc_evidence` 只 `SELECT/INSERT`；signal 只追加；exec plan 可更新、step 只追加 |

本地复现（先以 admin 迁移，再建同款受限 app role；密码只用于本地一次性库）：

```bash
export VERA_TEST_PG_DSN='postgres://admin@127.0.0.1:5432/vera_agent?sslmode=disable'
VERA_AGENT_PG_DSN="$VERA_TEST_PG_DSN" go run ./cmd/vera-agent-maintain -migrate

psql "$VERA_TEST_PG_DSN" -v ON_ERROR_STOP=1 <<'SQL'
CREATE ROLE vera_agent_app LOGIN PASSWORD '<local-only>';
GRANT CONNECT ON DATABASE vera_agent TO vera_agent_app;
GRANT USAGE ON SCHEMA agent, signal, exec TO vera_agent_app;
GRANT SELECT, INSERT ON
  agent.sessions, agent.inputs, agent.run_events,
  agent.run_stops, agent.review_decisions TO vera_agent_app;
GRANT UPDATE (title, title_source, title_version, title_updated_at)
  ON agent.sessions TO vera_agent_app;
GRANT SELECT, INSERT, UPDATE ON agent.turns, agent.messages TO vera_agent_app;
GRANT SELECT, INSERT ON agent.journal_facts, agent.journal_ops TO vera_agent_app;
GRANT SELECT, INSERT, UPDATE ON
  agent.journal_streams, agent.journal_traces, agent.journal_outbox,
  agent.journal_owners TO vera_agent_app;
GRANT SELECT, INSERT, UPDATE ON agent.cc_tasks, agent.cc_review_bindings TO vera_agent_app;
GRANT SELECT, INSERT ON agent.cc_evidence TO vera_agent_app;
GRANT SELECT ON agent.schema_migrations TO vera_agent_app;
GRANT SELECT, INSERT ON ALL TABLES IN SCHEMA signal TO vera_agent_app;
GRANT SELECT, INSERT, UPDATE ON exec.task_plans TO vera_agent_app;
GRANT SELECT, INSERT ON exec.task_steps TO vera_agent_app;
SQL

export VERA_TEST_PG_APP_DSN='postgres://app:<local-only>@127.0.0.1:5432/vera_agent?sslmode=disable'
go test ./internal/pgstore/... -run 'TestRunFlowPostgres' -v -count=1 -timeout 10m
go test ./internal/devhttp -run 'TestDevHTTPAgainstPostgres' -v -count=1 -timeout 10m
```

- 覆盖：pgstore 腿（admin DSN）`TestRunFlowPostgresDurability`、`TestRunFlowPostgresStopAndRecovery`、`TestRunFlowPostgresConflictRecovery`、`TestStoreContractPostgres`（与 SQLite 同一份方言契约：自动标题、重命名/CAS、int32 越界前置条件的一致性）与 `TestSessionInputReadPostgres`（会话输入读取：排序/上限/8 KiB 截断/reference/expired/scope，以及自动标题回读、重命名版本递增与 CAS 冲突）；dev HTTP 腿（admin + 受限 app DSN）`TestDevHTTPAgainstPostgres` 实际执行 app role 的 INSERT/SELECT 面（含 `GET /sessions/{id}/inputs` 回读、`PATCH /sessions/{id}` 的列级 UPDATE 授权与越界 `expected_version` 的 400 一致性）；执行期权限审计腿（admin DSN）`TestSignalPolicyAuditPostgres` 用真实 signal_log writer 写 suspend/deny/allow 三行并回读（含同一 canonical `tiers` token）；权限档位声明腿 `TestM3TierDeclarationsPostgres` 回读 host 启动声明行、任务绑定行（同 task trace、trace_seq 先于首条 decision）、decision 行 `tiers` 与任务视图快照一致，`TestM3TierDeclarationFailClosedPostgres` 用真实 PG 连接失败证明启动/任务 open fail-closed；`cmd/vera-agent-dev` 的 `TestM3TierStartupDeclarationsFromDifferentFlagsPostgres` 用两次不同 `fileTier` 配置的 host 装配/启动（一次 `read-only`，一次空值派生 `workspace-write`；经 `selectM3SurfaceForHost` 与 `devhttp.NewHandler`，不经过 CLI flag 解析）并回读两条不同 `tiers` 的 host 声明行（`created_at` 追加序可辨）。
- 本地 PG 门禁都做显式断言防止假绿：无 DSN 时 PG 用例的 SKIP 是常态（`bash scripts/check.sh` 末行会明确区分是否带 DSN）；带 DSN 的完整本地门禁要求每个 PG 步骤不出现 `--- SKIP`、且该步骤要求的任一 `--- PASS` 都在（`-run` 模式选不中也会被断言抓到）。执行策略与档位声明步骤以 `-p 1` 依次运行 `./internal/devhttp` 与 `./cmd/vera-agent-dev`，显式要求 `TestSignalPolicyAuditPostgres`、`TestM3TierDeclarationsPostgres`、`TestM3TierDeclarationFailClosedPostgres`、`TestM3TierStartupDeclarationsFromDifferentFlagsPostgres` 全部 PASS。
- app role 的 `UPDATE agent.turns`/`agent.messages` 属 M1 运行期写面：其**语义**由 admin DSN 的 pgstore 腿验证，但 app-role 下的 UPDATE **授权**本地门禁尚未执行；若后续把 M1 HTTP 面纳入 app-DSN 测试，需先验证该授权。
- ExecutionJournal 的 PG 腿使用 admin DSN（`TestJournalPG*`，含 EJ-1 的 `TestJournalPGAtomicCommit`/`TerminalOnce`/`StopCancel`/`UnknownRecovery`/`Fencing`/`AuditGapAndRetry`/`ProjectionCrashAndAmbiguous`/`PolicyDecisionAuditID`/`IdempotencyConflict`/`ConcurrentLockOrder`/`MessageDeltaNoAudit`/`PolicyTierDeclarations`/`ParentSignalBoundary`/`OwnerLivenessContextCancellation`，EJ-2 新增的 `TestJournalPGAdmissionFailClosed`、`TestJournalPGM2CutoverParity`、`TestJournalPGMigrationBackfill`，SL2-a 受控历史/恢复新增的 `TestPGThinkingControlledHistoryRoundTripAndNoLeak`/`TestPGModelRepliedDiagnosticsRoundTrip`、`TestJournalPGTraceParentV13`、`TestJournalPGTraceParentV12ToV13Migration`（`internal/devhttp`: `TestJournalPGM3RecoveryContinueAfterRestart`、`TestJournalPGM3RecoveryUnavailableWithoutAbandon`、`TestJournalPGM3ContinueRejectsUncleanCheckpoint`、`TestJournalPGM3ContinueRejectsBindingMismatch`），以及 EJ-3 的 `TestJournalPGM3RestartContinuesGateAndRebuildsReview`、`TestJournalPGM3AmbiguousCommitRetryIsIdempotent`、`TestJournalPGM3AmbiguousTaskOpenRetryIsIdempotent`、`TestJournalPGChangeStoreAtomicRollback`、`TestJournalPGM3ReplayOrderAcrossSixGenerationsFixedClock`、`TestJournalPGM3ConcurrentDecideIsIdempotent`、`TestJournalPGM3AmbiguousTaskOpenRequestMismatchRejected`、`TestJournalPGM3AmbiguousEvidenceEndRunRetries`、`TestJournalPGM3AmbiguousTaskOpenInterleavedEventsRetry`、`TestJournalPGM3ConcurrentCommitReviewDecision`、`TestJournalPGM3AmbiguousPrecheckOutcomeUsesCommittedEvidence`、`TestJournalPGM3ScopeIsolation`、`TestJournalPGM3ScopeMigrationFromV11`、`TestJournalPGM3ScopeMigrationFreshV12`；devhttp 的 EJ-3 腿是 `TestJournalPGM3SingleChain`、`TestJournalPGM3PolicySuspendAndCommitFailure`、`TestJournalPGM3PolicyDecisionCommitFailures`、`TestJournalPGM3AuditGapKeepsState`、`TestJournalPGPolicyTierDeclarations`、`TestJournalPGM3ContinuationPolicyStream`、`TestJournalPGM3ContinuationPolicyFirstWrite`（`cmd/vera-agent-dev` 的 `TestJournalWiringBuildsJournalRunConfigPostgres` 同时断言 M2-only devhost 不占 `vera-agent-host` scope、M3 启用时懒获取））；受限 app DSN 的 grant 探针 `TestJournalPGAppRoleGrants` 在设置 `VERA_TEST_PG_APP_DSN` 时实际用 app role 执行 journal 的 owner/开流/Record/Finish/读回/Drain，并断言 `agent.journal_facts` 与 `agent.journal_ops` 的 `UPDATE`/`DELETE` 均被 permission denied（append-only 授权面）；EJ-3 起同一探针还以 app role 经 `ChangeStore` 打开→推进 gate→Decide→关闭任务，写入 `agent.cc_tasks`/`cc_evidence`/`cc_review_bindings` 并断言 `cc_evidence` 的 UPDATE 被拒；本地完整门禁同时注入两个 DSN。
- 失败排查：先读 `-v` 输出里的**首个失败断言**；再核对 `agent.schema_migrations` 的最大版本与二进制要求的 schema 版本（失败步会跑 `vera-agent-maintain -check` 给出精确差异）。job 失败时还会打印 `agent.schema_migrations`、`agent` 表清单与 PostgreSQL service 日志尾部。版本不符先重跑 `-migrate`，不要改测试。

## Run with PostgreSQL and a real Router (advanced)

```bash
VERA_AGENT_PG_DSN='postgres://user@127.0.0.1:5432/vera_dev?sslmode=disable' \
  go run ./cmd/vera-agent-maintain -migrate
```

`-migrate` 追加 schema 到 v13（`pgstore.SchemaVersion=13`）：v7 创建 `signal` schema 与按月 RANGE 分区的 `signal.signal_log` 父表并幂等确保当月与下月分区；v8 追加 bootstrap 执行层 `exec` schema 与 `exec.task_plans`/`exec.task_steps` 两表（bootstrap 不建跨 schema FK，差量见 doc19 §六）；v9 增加可变会话标题元数据 `title_source`/`title_version`/`title_updated_at`，把既有行回填为 `server`/0 并收紧标题约束（非空、≤80 字符、来源闭集）；v10 纯加法创建 ExecutionJournal 的 `agent.journal_owners`/`journal_traces`/`journal_streams`/`journal_facts`/`journal_ops`/`journal_outbox`（终态事实 partial unique index、`terminal_seq` FK/CHECK、run/case 身份唯一索引；不改旧表）；v11 原样保留为未带 scope 的 ControlledChange 域表创建（`agent.cc_tasks`/`cc_evidence`/`cc_review_bindings`，与 task case stream 的 case facts 同事务写入，不是第二个 journal；不改旧表；旧 v11 DDL 不得原地改写）；v12 原地升级旧 v11 库到 scope 隔离形态：`cc_tasks` 重建 PK `(scope,task_id,generation)` 与 open 唯一索引 `(scope,task_id) WHERE open`；`cc_evidence`/`cc_review_bindings` `ADD COLUMN scope` 并回填（旧行保留，SET NOT NULL + CHECK `scope <> ''`）：先按 `(task_id,generation)` 从所属 `cc_tasks.scope` 回填；旧 v11 无 FK，历史清理 `journal_traces CASCADE` 等可能留下 cc_tasks=0 的孤儿 evidence/binding 行——仍为 NULL 的行再从存活的 `evidence.recorded`/`review.decided` case facts 与 `journal_streams.scope`（payload 的 task_id/generation/sequence/record_sha256 或 operation_id/decision_id）恢复；仍无法归属的行保留并以 `legacy-orphan:<task_id>` 作为非空 quarantine scope（按 task_id 分桶，不丢行、不失败、满足 NOT NULL/CHECK）；重建 `cc_evidence` PK `(scope,task_id,generation,sequence)`/record UQ `(scope,task_id,generation,record_sha256)` 与 `cc_review_bindings` op UQ `(scope,task_id,generation,operation_id)`/索引 `(scope,task_id,generation)`；重跑 Migrate 幂等；测试清理入口（如 `ej1Setup`）已显式 `TRUNCATE agent.cc_review_bindings, agent.cc_evidence, agent.cc_tasks`，不再依赖 `journal_traces CASCADE`；v12 **暂不给** `cc_evidence`/`cc_review_bindings` 补到 `cc_tasks` 的外键——旧 v11 遗留的孤儿（quarantine）行没有对应 cc_tasks 行，加 FK 会阻止其保留/升级，当前新写入由 ChangeStore 的 open-task 锁保证必属已有 task；若未来要加 FK，须先确定 legacy orphan 的归档/清理策略（真实 PG 回归 `TestJournalPGM3ScopeMigrationFromV11`（旧 v11 fixture 升级、旧数据回读与 scope 回填、新约束生效、ON CONFLICT arbiter；子测 `orphan_rows_recovered_or_quarantined`：旧 v11 无 cc_tasks 的孤儿 evidence/binding → facts 恢复 scope 或 quarantine、行数保留、幂等重跑、升级后新 scope 数据正常）、`TestJournalPGM3ScopeMigrationFreshV12`（全新库 v11→v12））；之后所有 ChangeStore 锁/UPDATE/INSERT/回读/replay 查询都带 `scope=fence.Scope`，不同 scope 的同名 task 可并行 open、证据链/评审/续流/close 互不读写（真实 PG 回归 `TestJournalPGM3ScopeIsolation`）。EJ-2 起 M1/M2 PostgreSQL 入口经 journal 写入并在同一事务镜像旧读取面；EJ-3 起 M3 PostgreSQL 入口（task-bound run、policy.decision、task/host 两级 policy.tier_declared、gate/evidence/review 域行）全部经 ExecutionJournal 提交；group 仍未迁移（EJ-4）。v13 为纯加法迁移：`agent.journal_traces` 增可空列 `parent_signal_id uuid`，持久化 trace 创建时的 `TraceSpec.ParentSignalID`；该 trace 尚无 outbox 时首条投影信号继承此列作为跨 epoch 父指针，已有 outbox 仍接上一条，旧行保持 NULL；并给 `run.resumed` predecessor 唯一性检查提供事务内 advisory lock（无新表/新列）。`-check` 等值校验库已到最新 schema 版本。SQLite bootstrap 没有 exec 层：其上的 exec 调用显式返回 `execstore.ErrUnsupported`，不会静默成功。只补 signal 分区时用 `-signal-partitions`（正常启动从不隐式建分区或迁移）：

```bash
VERA_AGENT_PG_DSN='postgres://user@127.0.0.1:5432/vera_dev?sslmode=disable' \
  go run ./cmd/vera-agent-maintain -signal-partitions
```

从旧数据库（v9 及之前，或已有 legacy turns 的 v10 库）升级到 ExecutionJournal 的 M1/M2 路径时，在 `-migrate` 之后显式执行一次幂等回填（可反复运行/中断后重跑；不需要单独的完成标记，按 keyset 游标分批、每行 `ON CONFLICT DO NOTHING`）：

```bash
VERA_AGENT_PG_DSN='postgres://user@127.0.0.1:5432/vera_dev?sslmode=disable' \
  go run ./cmd/vera-agent-maintain -backfill-journal [-backfill-batch-size 100]
```

回填把既有 `agent.turns`/`messages`/`run_events`/`run_stops` 映射为确定性 ID 的 `journal_streams/facts/ops`（`stream_id = uuidv5(ns, "run:"+run_id)`、`fact_id = stream_id+":"+seq`），保留原事件 seq；旧终态 turn 的终态 fact 保持原 seq 并使 `terminal_seq` 指向它，旧非终态 turn 保留原 state、`terminal_seq=NULL`，全部回填流 `owner_epoch=0`。写入前先按确定性 stream_id、`(kind='run',scope,run_id)` 与 run 唯一键（session+input / scope+request）检查既有流：已回填的确定性流或升级后新建的 journal-owned turn（随机 stream_id、已有镜像行）整行跳过——不插 facts、不建第二个 stream、不碰其既有行；因此 v10 混合库（旧 legacy fixture + 新 journal turn 共存）可幂等重跑。旧终态事件缺失/矛盾或 payload 不符合 registry 时回填报错而不是猜终态。不回写历史 `signal_log`、不伪造历史 outbox。新二进制启动时先 `AcquireOwner(scope)`（拿不到独占所有权则拒绝启动），再以带 fencing 的 `RecoverOpen` 只把旧 epoch 的打开流标 `unknown`（同时镜像到旧表）；已终态流不被改写。

```bash
VERA_AGENT_PG_DSN='postgres://user@127.0.0.1:5432/vera_dev?sslmode=disable' \
VERA_AGENT_ROUTER_BASE_URL='http://127.0.0.1:8080' \
VERA_AGENT_ROUTER_CREDENTIAL='dev-credential-id' \
VERA_AGENT_ROUTER_MODEL='deepseek-flash' \
  go run ./cmd/vera-agent-dev --dev-unauthenticated --addr 127.0.0.1:0 \
  --agent-instance dev-1 --access-file "$PWD/access.json"
```

缺少 Router 配置时宿主仍可启动，但每个 turn 在发出任何请求前 fail-closed；不会回退到 fake 模型。首条输入的 LLM 标题默认关闭；仅显式 `--title-llm` 才会复用同一 Router 生成标题（缺配置则启动失败，见「会话标题」节）。

## Turn signal trace (bootstrap, PostgreSQL only)

M2 主 service（`POST /sessions/{id}/turns`）在 PostgreSQL 路径上经 **ExecutionJournal** 提交 run 事实（`kernel/runflow` 的 `Config.Journal` 路径）：每个启动的 turn 分配一个 UUID `trace_id`；`input.accepted`/`run.started`/`message.*`/`model.dispatched`/`model.replied`/`tool_call.intent`/`tool_call.settled`/`tool_batch.settled`/`context.*`/`run.stopping`/终态 fact 在同一 journal 事务链里追加。带 `AuditSpec` 的 fact 在同事务生成一条 outbox 行（固化 `signal_id`、`signal_ts`、父链、信封与 payload）；dev host 的后台 outbox dispatcher 把这些已提交 Signal 投影到 `signal.signal_log`，重投使用同一固定 id/时间戳/payload，`ErrDuplicateSignal` 视为已投递：

| 顺序 | `event` | 何时投影 |
|---|---|---|
| 1 | `client_input_accepted` | `input.accepted` fact 提交 |
| 2 | `turn_started` | `run.started` fact 提交 |
| 3.. | `router_dispatch` / `provider_reply` | 每轮模型调用的 `model.dispatched` / `model.replied` fact（`attempt` = 轮次） |
| 可选 | `message_completed` / `context_compacted` / `context_compaction_failed` / `turn_stopping` | 对应 fact 提交（仅元数据；`message.delta` 不投影、不写 outbox） |
| 最后 | `turn_completed` / `turn_failed` / `turn_interrupted` / `turn_unknown` | 由 `Finish`/`FinishUnknown` 与终态状态、`terminal_seq` 同事务提交的唯一终态 fact |

- `parent_signal_id` 指向前一条已提交 outbox 行的 `signal_id`，形成单一线性父链；`trace_seq`/`prev_hash`/`curr_hash` 仍只由 signallog writer 投递时分配，journal 不预计算链位置。
- `channel_type`/`source`/`destination`/`topic`/`priority` 为有界常量；payload 只含扁平审计元数据（`event`/`status`/`reason`/`attempt`/`duration_ms`/`content_length`/`content_sha256` 等），**绝不含提示词、补全或工具正文**；`message.completed` 只投影 `content_length`/`content_sha256`，`message.delta` 正文只留在 fact-plane 与旧读取面。非白名单键/嵌套值/疑似 secret 由 S2 writer fail-closed 拒绝，本仓没有绕过 writer 的写 SQL。
- **审计失败策略（D1，2026-12-16 裁决）**：审计投影失败/延迟/缺失分区只会让 outbox 的可见 gap 增长（pending/attempts/last_error），**不再把已提交的 completed turn 改写成 failed**，也不改写已提交的终态、Stop 结果或策略决定；恢复后按固化的同一 Signal 重投。旧同步 `SignalSink` 的「审计写失败 ⇒ turn failed」条款只保留给尚未迁移的 M3/group 旧路径（见下），M2/M1 PostgreSQL 合同不再是它。
- **准入 fail-closed（I6/D6）**：模型派发前必须已提交 `model.dispatched` fact、工具执行前必须已提交 `tool_call.intent` fact；提交失败则模型不调度/工具不执行，run 尝试 `Finish(failed, reason=…_unrecorded)`，写不了 failed 时保持非终态、由带 fencing 的 `RecoverOpen` 标 `unknown`，**绝不 completed**。策略 `RecordedToolPolicy` 只在 `policy.decision` fact 提交成功后才使 allow/deny/suspend 生效并携带 journal 注入的 `audit_event_id`；提交失败一律 fatal，不允许 deny/suspend 被当作已记录返回；`policy_decision_unrecorded` 等 fatal 失败优先于并发 Stop，不会被改写为 stopped/completed。**范围说明**：`RecordedToolPolicy`/`ToolPrecheck.Fatal` 原先只是 kernel seam + 测试实现（`ej2Policy`）；EJ-3 起生产 M3 的 `m3JournalPolicy`（内嵌真实 `m3ToolPolicy` 的判定逻辑）在 journal-backed PostgreSQL 路径实现该扩展，旧 `m3audit` 路径只保留给非 PG 旧路径。
- **模型结果不确定**：现有 M1 `ErrModelUnknown` 合同保留为终态 `turn.unknown`（当前 owner 通过适配器扩展 `FinishUnknown` 提交，仍在同一 journal 事务内）；`RecoverOpen` 仍是唯一把旧 epoch 打开流标 `unknown` 的系统路径（D8）。
- **D10 / errata（lead 2026-12-16 裁定）**：为保留 M1 既有 `ErrModelUnknown → turn.unknown` 合同，允许**持当前 fence 的 owner** 经适配器扩展 `FinishUnknown` 把自己仍活跃的 `streaming`/`stopping` 流闭为 `unknown`；这不是 crash recovery（`RecoverOpen(fence)` 仍是旧 epoch/丢失 owner 的唯一恢复路径）。`FinishUnknown` 仅接受 `run.unknown`，拒绝 `turn-started`（`ErrInvalid`）与已终态流（`ErrAlreadyTerminal`），要求 `stream.owner_epoch == fence.Epoch` 且为当前 owner（旧 epoch 流 `ErrFenced` 零写入）；公开 `Finish` 仍拒绝 unknown，因此它不能成为覆盖 completed/stopped/failed 终态的后门。此裁定按 lead 要求在实现与 CHANGELOG 记录，待后续回填设计文档。
- **仅 PostgreSQL M1/M2 路径**：SQLite bootstrap 路径不使用 journal（`DurableRuns:false`，无 trace、无 signal），维持非验收锚（D5）。
- 分区由维护命令创建（见上）；当前/下月分区缺失时需投影的 fact 提交会被拒绝（`ErrNoPartition`，零写入），不会隐式建表。

### ExecutionJournal EJ-2: M1/M2 cutover, legacy mirror, and compatibility window

- **单写路径**：同一 `runflow.Service` 必须配置 `Journal` XOR 旧 `Store`（两者都配或都不配、journal 模式缺 reader/fence 或同时注入旧 `Signals` 都报 `ErrInvalid`）。journal 模式下 `StartTurn`/各事件/终态/`Stop`/`Recover` 走 `Start`/`Record`/`Finish`/`FinishUnknown`/`RequestStop`/`RecoverOpen`；读取走兼容读模型（`Reader`）。
- **Stop 窗口**：Stop 在 `turn-started` 窗口（execute 起点检查之后、`message.started` 提交之前）被接受时，流已是 `stopping`，`message.started` 被 registry 拒绝；run 随即从 `stopping` 合法地 `Finish(stopped)`，不会卡在无终态。真实 PG 回归：`TestJournalPGStopDuringTurnStartWindow`。
- **同事务 legacy mirror**：PostgreSQL journal 适配器（`pgstore.JournalStore` + `WithLegacyMirror()`）在同一事务里由已提交 journal facts 派生 `agent.turns`（state/last_seq/summary/ended_at）、`agent.messages`、`agent.run_events`（旧事件类型一一对应的 wire-visible fact，payload 保持旧形状，SSE/wire seq 仍从 1 连续）与 `agent.run_stops`。这是单写者的派生读模型，不是第二个 writer/提交点；`input.accepted`/`model.*`/`tool_call.intent` 等新 kind 及未来 case fact 不进旧 `run_events`。M2/M1 HTTP 合同、SSE replay 与历史读取形状不变。
- **幂等回填**：`vera-agent-maintain -backfill-journal` 可重入分批（见「Run with PostgreSQL」）。
- **保留旧路径（M5）**：`runflow.Store`、`SignalSink`、`signals.go`、`runsignals`、`m3audit`、`GroupSignalSink` 不删除；EJ-3 起 M3 task-bound run 的 PostgreSQL 入口改走 journal（`M3HostConfig.Journal`），非 PG/SQLite 旧路径、group worker 与旧单测继续走旧路径（group 为 EJ-4）。旧 `kernel/runflow` 的同步 signal 失败测试已显式改名为 `TestLegacySignalSink*`，只钉旧路径；M2/M1/M3 的新合同由真实 PG 腿 `TestJournalPGAdmissionFailClosed`、`TestJournalPGM2CutoverParity`、`TestJournalPGMigrationBackfill`、`TestJournalPGM3SingleChain` 等固定。
- **R1 fencing 的已知 wire 影响**：新 owner 对旧 epoch 的流（回填的旧 turn，或上一个进程恢复为 `unknown` 的流）的任何写命令，包括 `Stop`/`RequestStop`，都按 R1 返回 `ErrFenced` 且零写入（HTTP 走 503 存储未知，不返回旧 receipt）；旧终态不会被改写。当前 owner 自己打开的终态流上的重复 `Stop` 仍返回 `already-finished`/`stopped`/`stop-unknown`，不加事实、不改状态。这是设计 v3 D8/R1 的有意约束，不是回退。
- **D1 / F11 授权记录（不冒充新 ADR）**：本实现按 lead 在 owner 2026-12-16 授权下的设计 v3 裁决（D1）执行并在此记录：**审计投影失败只留 gap、不改终态/决定；allow/deny/suspend 以 journal 的 `policy.decision` fact 提交成功为生效门槛**（不再以 `signal_log` 行为门槛）。这是对设计 v3 D1 的 lead 裁决/owner 当日授权记录，**不是新的 ADR 批准**；F11 要求的长期失败语义 ADR/owner 确认仍作为后续文档项保留，不在本切片中冒充已完成。
- **EJ-3 落地**：PostgreSQL M3 入口的 task-bound run host 改走 journal（不再用 `MemoryStore`）；ControlledChange 的 PG `ChangeStore` 在同一事务经 `TxJournal.AppendCaseTx` 写 `cc_tasks`/`cc_evidence`/`cc_review_bindings` 域行与 task case facts/outbox；人审决定行、绑定与 `review.decided` fact 同事务；`policy.decision` 与 task/host 两级 `policy.tier_declared` 均为 journal fact（`audit_event_id` 只由 journal 事务内注入），生产 `m3ToolPolicy` 经 `RecordedToolPolicy` 先提交后生效；PG 路径不再装配旧 `m3audit` writer。EJ-4（group）仍未实现：group 与非 PG 旧路径的 run 事实仍是进程内/旧路径；ControlledChange 的 `FileStore`/`MemoryStore` 仍只是非 PG 可替换域日志适配器，不是 durable PG 权威。

## M3 controlled-change host (development only)

显式传入 `--m3-worktree-base`、`--m3-target-repo`、`--m3-verify-manifest`、`--m3-precheck-reviewer` 才启用 `/m3` 命名空间；任一不可用则整面 `503 refused/not_configured`，不半启用。该面的确定性 precheck reviewer 是开发测试 seam。

**ControlledChange 深 module（2026-12-16）**：`/m3` 的生命周期事实由 `runtime/controlledchange` 拥有：Task（含 generation）、CandidateKey、gate 状态机（只允许最新 run 推进，终态不可改写；同一 run 的并发完成由 per-task claim 串行化，自动 precheck→verify 只跑一次；replay 复用同一转移校验）、append-only 且按 generation 哈希链的 EvidenceRecord、人审决定到 module 生成证据的绑定，以及 append-only 的领域 Store。`internal/devhttp` 仅保留 adapter/鉴权/wire；worktree、precheck、verify、task-bound runflow 是注入 adapter。**非 PG/SQLite 旧路径**默认仍用进程内 `MemoryStore`（重启丢任务与证据）；该旧路径上 `M3HostConfig.JournalPath` 非空时改用 module 的 fsync JSONL `FileStore`（独占 `<journal>.lock` 单写者：第二个 `OpenFileStore` 报 `ErrStoreLocked`，`Close` 释放，异常退出留下的 stale lock 须确认无写者后人工移除；纯本地校验/编码拒绝不毒化健康 store，已尝试写盘（open-for-append/write/sync/close）失败才将该实例标为 poisoned，后续写/读报 `ErrStorePoisoned`，必须 `Close` 后重开），重启可回放 Task/gate/证据链/review 绑定；**PostgreSQL 路径**（`M3HostConfig.Journal`，EJ-3）改由 ExecutionJournal 持久化（`pgstore.ChangeStore` + journal facts/outbox，见下）。进程内 worktree 与 run 句柄尚不跨重启重建，回放出的旧任务在路由上读作 `unknown_task` 并在显式 retire 后允许同 id 重开为新 generation。**durable 边界（必读）**：在**非 PG/SQLite 旧路径**上，该 `FileStore` 只是 ControlledChange 的领域日志/可替换 store adapter（Task/gate/evidence/review 绑定），**不是 runflow 执行日志，也不代表 run 事实或整条受控变更闭环 durable/PG durable**；该旧路径的 task-bound runflow 仍使用 `runflow.NewMemoryStore()`，run/turn/events 重启即丢。**PostgreSQL EJ-3 路径**上，task-bound runflow、ControlledChange 的 task/gate/evidence/review 域行与 case facts/outbox 全部经 ExecutionJournal 同事务提交（`TxJournal.AppendCaseTx`），不再使用 FileStore/MemoryStore 或独立 `m3audit` writer；任务级 `policy.tier_declared` 是 task case stream 首条 fact，host 启动声明在独立 `vera-agent-host` scope/trace。按主仓 ExecutionJournal 设计 D2（`docs/specs/execution-journal-design.md`，已合入 b0777076），**ExecutionJournal 是唯一最终权威**，ControlledChange 域日志不得成为第二权威，后续经 `TxJournal` 接入并被替换。对打开的 M3 任务，`POST /review-decisions` 的 accept 证据包由 module 从当前五类证据生成并绑定到精确 candidate key；accept 与 reject（即使省略 evidence）都必须匹配 live candidate key，请求省略 `evidence` 的 accept 使用 module 包、传入的 `evidence` 必须与之一致，否则 `409 refused/conflict/evidence_not_current`，候选变更/证据不全同样拒绝。**非 PG/FileStore 旧路径**的 review 提交协议为 `review.prepared`（durable intent，仅准备创建新 record 时写）→ `m3review.Store` 写/重放 decision → `review.bound`（两存储边界见残余 (3)）；**PostgreSQL EJ-3 路径**的 review 行、绑定行与 `review.decided` fact 经 `pgstore.ChangeStore.CommitReviewDecision` 在同一个 PostgreSQL 事务提交（无独立 intent/补绑窗口，operation 重放返回已存绑定）。旧路径细节：已绑定 decision 的同 operation 重放直接按已有 durable binding 校验 DecisionID/RecordSHA256/TaskID/Generation/Candidate 并返回 `Replayed=true`，不要求当前 packet 等于 stored packet，也不新增 intent；未绑定记录只有在 evidence packet 与当前 module packet 逐项一致且 intent/binding 证明该 generation 的 module 来源时才补绑，legacy caller evidence、证据已变或无法证明来源时返回 `ErrReviewOriginUnproven`（HTTP `409 refused/conflict/review_origin_unproven`）并保留原 unbound decision 供人工对账。POST 响应与 `GET /review-decisions`（by candidate 与 history）均返回 `bound` 与 `evidence_source`（`module` / `none` / `caller`）；GET provenance 依赖 journal 回放出的 module binding，无 binding 或 legacy/journal 缺失记录按 `bound=false, evidence_source=caller` 处理。未打开任务沿用原 free-standing review 行为（调用方证据仅结构校验，响应 `bound=false, evidence_source=caller`）。CLI 尚未暴露 journal path 参数，由宿主装配方通过 `M3HostConfig.JournalPath`（旧路径）或 `M3HostConfig.Journal`（PostgreSQL EJ-3 路径，`cmd/vera-agent-dev` 在 M3 启用时装配）接线。

**已知残余（2026-12-16 评审后，不宣称已解决）**：(1) `Open` 失败后的 rollback 保留 opening reservation 到精确 handle 关闭完成；rollback Close 失败时进入 pending-rollback（`Open` 对同 id 重试 rollback 前拒绝覆盖，成功后才释放）——但该状态只在进程内，进程崩溃后需重启恢复，不是 durable pending-rollback 记录。(2) `Close` 在 workspace 关闭成功后若 `task.closed` 追加失败，任务标记为 workspaceClosed（读路径返回 `unknown_task`，`Close` 可重试且不重复关闭 adapter），但该标记只有进程内状态；崩溃后由 journal 回放为 recovered 任务。(3)（仅 legacy 非 PG/FileStore 路径；PG EJ-3 路径 review 行+绑定+`review.decided` 同事务）review 决策的两存储边界：`review.prepared` intent 先落 module journal，随后写 `m3review.Store`，再追加 `review.bound`（无跨 store 事务）；已绑定 decision 的幂等重放只依赖 durable binding 与 review record，不重算 packet；未绑定记录的补绑要求当前 packet 与 stored packet 一致且 intent/binding 证明 module 为当前 generation 产出，否则 `ErrReviewOriginUnproven` 并保留未绑定 decision 供人工对账；若任务 generation/candidate 已变化，不能把旧 decision 绑定到新 generation。(4) 普通 `/turns` 的 `StartTurn` 成功后才写 module `BeginTurn`：若该持久化写失败，handler 返回 storage 失败而非成功，但已启动的 run 无 gate/watcher 绑定，需要重启/人工处理；显式 `/continue` 已改为 Start 只提交 successor（不启动执行），先 `BeginTurn` 绑定 gate/LatestRunID 成功后再 `ActivateContinuedRun`，Start 后 BeginTurn 前崩溃的孤立 successor 由恢复 pass 经 `Task.RunSessionID`+`journal.List` 对账为 terminal unknown（不自动执行），同 operation 重试可 replay；watcher 的 `EndRun` 持久化失败仅记录日志；`RunGate` 错误已显式映射不再丢弃。(5) `m3TaskState` 通过 `LiveTask` 在 module 锁内原子取得 Task 快照与同一 generation 的 WorkspaceHandle，并校验 adapter handle 身份；跨路由与并发 retire/reopen 的完整线性化仍依赖 module 锁与 adapter 身份检查，不是多进程协调。(6) `NewHandler` 返回值提供 `Close() error` 以释放 `JournalPath` 的 FileStore writer lock（`NewService` 失败路径也会释放）；宿主进程应在退出路径调用；异常退出遗留的 stale lock 需人工确认后移除，且进程崩溃时不保证 Close 已执行。 (7) EJ-3 journal-backed PG 路径的残余：policy 的 `policy.decision`/`policy.tier_declared` 只投影既有扁平审计 payload（`capability_ref`/`capability_digest` 留在 fact-plane，不进 `signal_log`）；提交后丢确认（ambiguous commit）的 gate/close/evidence/task.opened 重试已幂等：gate/close 用稳定语义 op key 的重放检查前置到任何可变域行/PK 写入之前；task.opened 经 `CommittedTaskOpened` 按 task_id 回读当前唯一 open 行对应的已提交 task.opened payload（canonical Task 的原始 server-assigned generation/OpenedAt/TraceID），即使首次 open 丢确认后有其它任务 open/gate 推进了内存序号、重试请求推导出更大 generation，也采纳原 generation 而不触发 `cc_tasks_open_uq` 23505 或制造不可见孤行，且不回退内存链位置（next open 仍得新 generation，close 后重开 A 得严格更大 generation）；adopt 前逐项校验请求身份（Scope/TargetRepo/RepoRef/BaselineCommit/WriteSetDigest+Allow/Exclude/Tiers/TraceID/SchemaVersion/State=open；generation 为服务端分配不作请求身份），不匹配返回 `ErrConflict`、不发布 live handle 且不改已提交行；`CommittedTaskOpened` 同时校验当前 owner fence/epoch（真实 PG 回归 `TestJournalPGM3AmbiguousCommitRetryIsIdempotent`、`TestJournalPGM3AmbiguousTaskOpenRetryIsIdempotent`、`TestJournalPGM3AmbiguousTaskOpenRequestMismatchRejected`、`TestJournalPGM3AmbiguousTaskOpenInterleavedEventsRetry`）；重启后旧 epoch 的 task case stream 按 D8 只读，新 owner 在 `task:<id>:gen:<g>:epoch:<epoch>` 新 case stream（新 trace）上继续 gate/review，因此跨重启的一个 task 可能有多条 case stream/trace（初始 trace 与各 epoch 续流），不再是单 trace；M3 policy face 的 `m3TaskCaseStream` 经 `ChangeStore.EnsureTaskCaseStream` 惰性确保当前 fence epoch 的 task case stream：已有当前 epoch 流则复用，否则在同一事务里开 `task:<id>:gen:<g>:epoch:<epoch>` continuation；即使新 epoch 的第一条写就是 policy.decision（此前无 gate/域行写、尚无 continuation 流）也能成功（真实 PG 回归 `TestJournalPGM3ContinuationPolicyStream`（gate-first）与 `TestJournalPGM3ContinuationPolicyFirstWrite`（经真实 m3JournalPolicy 的 policy-first；同 epoch 第二条 decision 复用同一续流））。**同源 trace（C4 已接线）**：重启续流后 gate/evidence/review/policy 写入 continuation 新 trace；C4 恢复 pass 经 `EnsureTaskCaseStream` 取得当前 epoch continuation trace 并传给重建的 run host，successor run 也在该当前 trace 上写入（跨 epoch 首信号 parent 由 v13 `journal_traces.parent_signal_id` 接续）；另 `m3TaskTraceID` 由 (handler startup salt, scope, taskID) 确定性派生、不含 generation：同一 task id 关闭后在同一 handler 内重开会沿用同一 trace（D3「一个 task 一个 trace」的当前解释；generation 仍由 server 严格递增并在 Replay 排序键中区分不同 generation 的 case stream）；Replay 按 task.opened generation 再 epoch 的确定性键排序（不依赖 `created_at` 或随机 stream UUID；`TestJournalPGM3ReplayOrderAcrossSixGenerationsFixedClock`）；`vera-agent-host` owner scope 只在 M3 journal surface 实际启用时懒获取（M2-only devhost 不被阻塞；同一 PG 库上多个 M3 journal host 仍按单写者互斥）；同 operation 并发 Decide 经原子 store 幂等（`TestJournalPGM3ConcurrentDecideIsIdempotent`）；review 决策行/绑定与 `review.decided` fact 的同事务失败回滚由 `TestJournalPGChangeStoreAtomicRollback` 覆盖；evidence 幂等不依赖结果文档时间戳相等（生产 precheck 每次 fresh `EvaluatedAt`、verify 每次 fresh `StartedAt`/`FinishedAt`、`ResultSHA` 可变，仍以结果文档自身时间作为 RecordedAt；`CommittedEvidence` 核对 `record_sha256` 列，reconcile 用 `validateEvidenceRecord` 重算 digest 与 SchemaVersion 校验）：`ChangeStore.CommittedEvidence` 暴露已提交 `cc_evidence` 链，`recordEvidence` 追加前对账内存链并按 sequence/prev/kind/candidate 采纳已提交记录；提交确认丢失时回读已提交链，同一次调用（读回可用）或重试（先对账/采纳）都返回已提交结果——first-committed wins，不覆盖已提交 evidence、不产生同 sequence 冲突、不重复写；`completeRunGate` 对 `ErrEvidenceStore`（提交/回读存储故障）返回错误并保持 gate running，绝不把已 passed 的 precheck 降级为终态 `precheck_error`；**outcome 以已记录证据为准**：`recordPrecheckResult`/`recordAutoVerification` 返回有效（新提交或已采纳）EvidenceRecord 解码出的结果，`Precheck`/`Verify` 返回与 latest committed evidence 一致的 outcome，`completeRunGate` 用采纳后的 precheck/verification 结果决定 `precheck_failed`/`awaiting_review`/verification，fresh 重跑结果与已提交证据不同时不会被静默当作 replay 后用于决定 gate；真实 PG 回归 `TestJournalPGM3AmbiguousEvidenceEndRunRetries`（fresh 时间戳+读回失败→EndRun 返回错误后可重试到 awaiting_review；仅丢确认→同一次 EndRun 采纳并到 awaiting_review 两臂）、`TestJournalPGM3AmbiguousPrecheckOutcomeUsesCommittedEvidence`（已提交 failed precheck + fresh passed 重试 → gate `precheck_failed`/failed/not_run、无 verification evidence、无新 passed evidence、无 awaiting_review；`Precheck` 返回 committed failed）与 `TestJournalPGM3AmbiguousCommitRetryIsIdempotent`；C4 最小恢复切片已重建跨重启 worktree/run 句柄（启动 recovery pass 校验 Reattach 并重建 task-bound run host，recovered task 不再被读路径 Abandon；不可恢复显式 `recovery_unavailable`；显式 continue 在干净检查点创建带 lineage 的 successor，先 BeginTurn 再激活执行）；带 fencing 的 gate/review 续跑与 continuation policy 记录仍由 `TestJournalPGM3RestartContinuesGateAndRebuildsReview` 与 `TestJournalPGM3ContinuationPolicyStream` 证明）；非 PG/SQLite 路径维持原样（仍用 MemoryStore/FileStore 与旧 `m3audit`，D5 非验收锚）。

每个打开的 M3 任务还绑定一个任务专属 run service：`POST /m3/tasks/{id}/turns` 起一个 turn（复用 runflow 状态机），`/m3/tasks/{id}/runs/{rid}`、`/events`、`/stop` 读/停该 run。该 run 的模型工具表 = 任务的 3 个只读工具 + 3 个编译写工具（写窗口即该任务的 detached worktree 与写域，模型不可选）；写提案先过 permit + 参数校验，结果按既有 disposition + paired synthetic result 回填，`write_failed` 按 unknown 如实上报。模型结束编辑后宿主自动对同一 candidate 跑前核：通过则自动固定验证并留下证据等待人审决定；未通过时 run gate 的 `status` 仍为 `precheck_failed`，`reason` 用有界三值区分 `precheck_failed`（机械/语义拒绝）、`precheck_needs_human`（需人工签字，D4）、`precheck_unknown`（语义结果未确认），不再回显失败 checklist id，前核证据仍保留。M2 主 service、`/sessions|/runs` 路由与 P00-01 不受影响；模型没有前核/验证工具，不能跳过。

**兼容性注记（#354，gate `reason` 词汇收紧）**：`gate.status`/`gate.verification` 未变，`gate.reason` 由「首个失败 checklist id / 语义 token」收紧为上述有界三值。规范侧核对结论：`docs/specs/m3-controlled-change-delta.md:154` 只把 gate 定义为含可选 `reason` 的对象，`:165` 明确 `reason` 是「可选的有界机器码」，**未冻结取值面**（冻结的是 `status`/`verification`）；因此本变更**无契约变更**，只有消费方需要 re-pin。主仓唯一已知消费方是 acceptance `m3-react-write-loop`：`scripts/acceptance/fixtures/expected/m3_react_write_loop.json:67` 的 `negative_gate_reason` 仍钉 `diff_present`，`scripts/acceptance/cases/m3-react-write-loop/entry.py:26`（docstring）与 `:491-496`（精确断言）、`scripts/acceptance/README.md:317`/`:528` 的说明文字需同步改为 `precheck_failed`。这些主仓文件不在本仓改动范围内，由主仓票 **#417** 执行 re-pin；依赖顺序为 **#354 合入 → 主仓 gitlink bump → #417 执行**。在 #417 落地前，主仓 `--case m3-react-write-loop` 预期红（属预期消费方 re-pin，不是本仓回归）。

**兼容性注记（#418，M3 verify 候选读取消分类）**：新增的 `499 refused/cancelled/request_cancelled` 只出现在本地开发宿主的 `/m3` 错误面，且仅当客户端已断开（响应不可达，仅用于宿主日志与机械断言）；`Verifier.Verify` 的成功/失败/超时/取消语义与 termination 证据、`/m3` 路由形状、P00-01 均未变。取消落在「宿主读候选」窗口时，`POST /m3/tasks/{id}/verify` 会在应答前记一条 `not_run` attempt（`reason=cancelled_before_candidate`、零 candidate binding）；`GET /m3/tasks/{id}/evidence` 的 verification 类对该零绑定记录报 `unknown`（按旧的「key 与 live key 不同 → stale」约定会误报 stale），有界 `result_sha256` 照常可读。该任务只保留最新一条验证事实（last-writer-wins），取消记录会替换上一个 attempt，故其 termination 证据不再出现在 evidence 读面。主仓 `docs/specs/m3-controlled-change-delta.md` §10.3（错误面闭集）/§10.4（verification 状态规则）与 acceptance `scripts/acceptance/cases/m3-negative-matrix/entry.py` 的早取消 not_run 分支需随 gitlink bump re-pin，由主仓票 **#452** 承担；依赖顺序为 **#418 合入 → 主仓 gitlink bump → #452 执行**。在 #452 落地前，主仓 spec 的 §10.3/§10.4 与本仓实现对 499/零绑定 unknown 存在文档偏差（spec 自标实现约定、不冻结），acceptance 早取消分支因 #363 屏障当前不可达，`--case m3-negative-matrix` 预期不受影响。

## Bounded shell tool (M3 task-bound, development only)

SL1-b 的有界 shell 工具（#467）让模型在 M3 任务 run 中提议**一条 argv 级命令**，由开发宿主在一次性 podman 容器中执行。它**默认不启用**：`M3HostConfig.Shell` 为 nil 时 `shell` 工具既不在 permit 里也不在模型可见工具表中，模型连提议都做不到。传入 host-only grant（含任务 worktree 内的写域 + 注入的 sandbox backend）后才启用；无授权或沙箱不可用一律结构化拒绝，**不降级为宿主裸执行**。宿主配置层最初只到 `M3HostConfig.Shell`（#467）；#473 起 dev host 用 `--m3-shell-write-domain` / `--m3-shell-backend` 把它暴露成命令行入口（见下「dev host 启用面」）。执行期判定属 S4（#468，见下节）：shell 的结构/策略拒绝在 precheck 阶段以统一拒因闭集返回，写域还必须被任务 WriteSet 的目录规则覆盖。

| 项 | 承诺 | 不承诺 / 已知 partial |
|---|---|---|
| 命令形态 | `argv` 数组直接 exec，无 shell；重定向/管道/命令替换/控制流/heredoc/换行/进程替换/变量展开在判定面结构性拒绝；`sh`/`bash`、命令包装器（`env`/`xargs`/`nice`/`timeout`/`stdbuf` 等）、sandbox/host 控制命令与网络抓取器拒绝 | 结构检查只看**直接 argv[0]**：不解析命令自身派生子进程的语义（`find -exec`、`awk system()`、构建工具、解释器内部的命令），execve 级拦截属后续；接受 `python -c` 这类 argv 级解释器（受沙箱约束，不经本结构层） |
| 文件效应 | 任务 worktree 只读挂载 + 授权写域以同路径读写挂载；`cwd` 必须落在写域内（`..`、绝对路径、symlink 越界、缺失目录均拒）；容器根只读 + `/tmp` tmpfs | Windows drvfs 不映射 ACL/mode；写域是挂载粒度；S4 起写域还必须被任务 WriteSet 的目录规则覆盖（`WriteSet.CoversSubtree`），但写域内逐文件 exclude/hard-deny 过滤仍不可在挂载内执行；宿主侧 junction/symlink 语义与 Linux 不同 |
| 网络 | `--network none`（仅 lo、无路由、无 DNS） | 未实现 allowlist；宿主以 `network=allowlist` 启动即被拒绝（`ErrTierNotSupported`），不静默映射为 `none`；不承诺 DNS 级拦截或数据外带防护 |
| 进程/资源 | 每命令一个一次性容器；`--cpus/--memory/--pids-limit` 限额；watchdog 超时后 kill 整个容器 cgroup | Phase 2 单机恒 shared-host，不承诺内核隔离/防逃逸；限额不是安全边界 |
| 输出 | stdout/stderr 各默认 64 KiB 上限；超限继续 drain 并标记 `output_truncated`；退出码/宿主 kill 事实/耗时如实回填 | 不回填编造的 signal 数值（宿主 kill 的是容器 cgroup，实际字段是 `kill_reason`）；Windows podman 客户端逐行吞吐约 50–60 KB/s，大产物应写工作区文件 |
| 取消/清理 | ctx 取消、watchdog 超时或 **turn 级 Stop**（取消 run 级 ctx）→ `podman kill` + drain + 有界 `podman rm -f`；**host 启动时一次**按 `vera.sl1b.managed` label sweep 崩溃残留（并跳过本进程在跑 run 的容器）；关闭任务/宿主取消仍生效 | 宿主崩溃/强杀后只能尽力 sweep，partial 如实上报；`rm -f` 未确认时 `cleanup=partial`（不静默成功）；两 dev-host 进程共用同一 podman machine 不在支持面内（跨进程 sweep 无法区分） |
| env/凭据 | 只转发 host 声明清单的**变量名**（`-e NAME`，值不进 argv、不继承宿主 env）；本票凭据面为空，凭据形态变量直接拒启 | 不承诺对同宿主用户保密（`podman inspect` 窗口）；完整凭据注入属后续 |

失败分类互斥且机读：`ok` / `nonzero_exit` / `timeout` / `cancelled` / `output_truncated` 都是**已执行**结果的 `output.code`（`killed` + `kill_reason` 是宿主观测的终止事实）；`invalid_command` / `forbidden_command` / `sandbox_unavailable` 是未执行的拒绝，带机读 `code` 与 `hint`。S4（#468）起 M3 宿主在 precheck 判定面把这三类映射到统一拒因闭集（`INVALID_REQUEST` / `FORBIDDEN_TOOL` / `SANDBOX_UNAVAILABLE`），独立 `hint`/`axis`/`target`/`scope`/`audit_event_id` 字段随 synthetic result 回填；执行边界仍保留原 code 作为第二道 backstop 并按 `denied`/`unavailable` 分类。`sandbox_unavailable` 以 spike 口径按 podman 保留退出码 **125**（以及 probe 失败/启动失败）判定、不依赖本地化的 stderr 文本；容器内命令自身 exit 125 与后端失败不可区分，是该口径的已知代价。运行期出现一次 `sandbox_unavailable` **不永久关闭**工具：下一次调用会重新 probe，成功则继续执行。S4 起「拒绝不消耗工具轮次预算」已实现（全拒的轮次不计入 `MaxToolRounds`，另设 `MaxRefusedToolRounds` 绝对上限），见下节。

**turn Stop 取消在跑 shell（#477）**：runflow 的 `ToolExecutor` 增加**可选** `ContextToolExecutor`/`ExecuteContext(ctx, tool, args)` seam；既有 executor 不实现时仍走原 `Execute`，行为不变。turn 的 Stop 在关闭 stop 信号的同时取消 **run 级 ctx**，M3 执行器把该 ctx 与任务寿命 ctx 取交集后交给 `shelltool.Tool.Run`，因此 shell 走既有 `podman kill` → drain → `podman rm -f` 路径，不需要第二套清理机制。判定面之后只允许「取消」，不得改参/改目标（ADR-059 Q6）；命令已经进入执行边界，所以工具记录仍是 `disposition=executed`，结果如实回填 `output.code=cancelled`、`killed=true`、`kill_reason=cancelled`（宿主观测值，不伪造 signal）；`rm -f`/容器消失未确认时 `cleanup.container_removed=false` 且 `enforcement.cleanup=partial`，不静默算成功。时序上限：Stop 后 kill 立即开始；`podman kill`、kill 后等待客户端退出（最多两次等待）与 `podman rm -f` 各自受 `PodmanConfig.OperationTimeout`（默认 10s，上限 60s）约束，因此最坏情况是数个操作超时的上界，正常路径通常 1–3s；本机实测 dev-host Stop → turn 终态 ≈2.3s、Stop → 容器消失 ≈2.2s（sandbox 层 ctx cancel → `Run` 返回 ≈1.3s），leg 断言整段 ≤20s。可复跑证据：`kernel/runflow` 的 `TestStopCancelsInFlightContextToolExecution`、`internal/devhttp` 的 `TestM3ShellTurnStopCancelsInFlightShell`、`internal/sandbox` 真实容器取消子用例，以及 `cmd/vera-agent-dev` 的 `TestM3ShellStopKillsContainerPodmanIntegration`（真实 Stop 路由 + podman：容器/client 限时消失、`vera.sl1b.managed` sweep 无残留、Windows 无残留 `podman` client 进程）。

单测不依赖 podman（注入 fake CLI / fake backend）；真实容器腿显式 opt-in：

```bash
GOWORK=off VERA_TEST_PODMAN=1 go test ./internal/sandbox -run TestPodmanSandboxIntegration -count=1 -v -timeout 10m
```

未设 `VERA_TEST_PODMAN=1` 时该用例显式 `SKIP`（不是 PASS）；需要本机 podman machine 运行且 `docker.io/library/alpine:latest` 已存在。用例覆盖：只读命令成功、写域外写被只读挂载拒绝、写域内写成功、超时被杀且清理无残留、**ctx 取消（turn Stop 的同一条 kill/remove 路径）在限时内杀掉并移除容器**。dev host 接线层的同门控腿是 `cmd/vera-agent-dev` 的 `TestSelectM3ShellPodmanIntegration`（同样无 env 显式 SKIP）与 `TestM3ShellStopKillsContainerPodmanIntegration`（真实 Stop 路由，无 env 显式 SKIP）。

### dev host 启用面（#473）

`cmd/vera-agent-dev` 提供两个 **host-only** flag，把 `M3HostConfig.Shell` 从「只能在 Go 内注入」变成命令行入口。两者都不提供时与旧行为完全一致：不构造 backend、不 probe、`shell` 不在模型工具表与 permit 里。

| flag | 取值 | 说明 |
|---|---|---|
| `--m3-shell-write-domain` | `task-worktree-relative dir`；空 = 不启用 | 授予 shell 的 `workspace-write` 写域。启动时以 `--m3-target-repo` 为根校验：必须存在且是目录；`/` 与 `\` 统一规范化成同一个相对域；绝对路径、`..` 越界、symlink/junction 解析逃逸、文件、缺失一律启动即拒。任务打开时 devhttp 再针对该任务的 detached worktree 解析同一相对域（worktree 里不存在则任务 open 失败闭，不静默缩小） |
| `--m3-shell-backend` | `none`（默认）/ `podman` | 沙箱后端。仅 `podman` 实现；其他值启动即拒。启动时对所选 backend 做一次 probe：失败即 fail-closed（`exit 1`），**不**启动成「已配置但永远拒」的死 shell |
| 组合校验 | — | 只给写域不给 backend、只给 backend 不给写域、给了 shell flag 但 `/m3` 不可用、shell 与**不可用的档位声明**（闭集外、`danger-full-access`、`network allowlist`、`network full`、`process isolated`）冲突 → **启动显式失败**（配置类 `exit 2`），不静默禁用。只有合法的 `read-only` 声明仍可启动：宿主启动、shell 仍暴露，每次调用在策略面被 `FORBIDDEN_TOOL` 拒（文件轴仍 `full`）；`allowlist` 不是可启动档位，任何声明路径都启动即拒（`ErrTierNotSupported`），不静默映射为 `none` |

接线：仅当写域非空且 backend=`podman` 时，启动构造 `sandbox.NewPodmanBackend`、用 `shelltool.NewTool`（root=dev host 仓库 worktree 的 `--m3-target-repo`）校验写域并 probe，然后注入 `M3HostConfig.Shell`（grant = 规范化写域 + backend）。任务 run 的工具表/permits 由 devhttp 的 `buildM3ShellTool` 从该 grant 构造，**模型看不到 `--m3-shell-*` 的任何值**。

启动日志始终声明 shell 状态（即使默认关），示例（合法组合）：

```
M3 host surface: enabled (...); execution policy: tiers file=workspace-write network=none process=shared-host (derived: ...); enforcement file=partial network=full process=partial cleanup=partial; execution policy audit: in-memory only (no PostgreSQL signal_log; deny/suspend/allow decisions and tier declarations are NOT durable); M3 shell tool: enabled (backend=podman; write_domain=internal/admission; file=partial network=full process=partial cleanup=partial)
```

默认关时同一位置是 `M3 shell tool: disabled (empty --m3-shell-write-domain; the model tool table and permit carry no shell)`。`file=partial` 只在 shell 挂载真能执行时出现（workspace-write + network `none`）；read-only 下 shell 调用在执行前被拒，文件轴仍 `full`——此时宿主**照常启动**（`enabled ... file=full`），因此「`--m3-file-tier read-only` + shell flags」可用于取得 `FORBIDDEN_TOOL` 的真实拒绝读数，而不是启动错误。`network allowlist` 声明则启动即拒（`exit 2`），不会启动成可接受任务的宿主。

**S5 阶段 B 真实 run 命令模板（host 侧）**：真实 run 由主仓 acceptance 驱动；驱动把下列 host flag 透传进 Agent 进程（主仓 `real_m3.py` 的透传属主仓改动，不在本仓）。模板在 **VERA 主仓根**执行，`VERA_ROOT` 同时作为 `go run`（agent 仓）与 target repo 路径的基准，逐行 cwd 自洽；零调用 preflight 通过后再花预算：

```bash
# 在 VERA 主仓根执行；agent 仓 = modules/vera-agent，target repo = modules/vera-router。
# 前置（治理）：capability schema 需显式迁移；启动会幂等 seed 7 个 Release，但不会自动 review/grant：
#   VERA_AGENT_PG_DSN=... go run ./cmd/vera-agent-maintain capability migrate
#   VERA_AGENT_PG_DSN=... go run ./cmd/vera-agent-maintain capability review -tool read_file -review-id ... -verdict approved -rule-version ... -evidence-digest ...
#   VERA_AGENT_PG_DSN=... go run ./cmd/vera-agent-maintain capability grant -tool read_file -grant-id ... -scope dev:local -subject-kind role -subject agent-runtime
#   （create_file/patch_file/delete_file/shell 等同理；shell 还需 host grant/tier/policy）
# 前置（设备）：podman machine 已启动，alpine digest-pinned 镜像已存在；access.json / verify-manifest.json 由 owner 注入。
# 工具面只有在 VERA_AGENT_CAPABILITY_MODE=required + PG DSN 下才可启动；否则启动前即拒绝。
VERA_ROOT="$PWD"
cd "$VERA_ROOT/modules/vera-agent"
VERA_AGENT_CAPABILITY_MODE='required' \
VERA_AGENT_PG_DSN='postgres://user@127.0.0.1:5432/vera_dev?sslmode=disable' \
VERA_AGENT_ROUTER_BASE_URL='http://127.0.0.1:8080' \
VERA_AGENT_ROUTER_CREDENTIAL='<owner-injected>' \
VERA_AGENT_ROUTER_MODEL='deepseek-flash' \
  go run ./cmd/vera-agent-dev --dev-unauthenticated --addr 127.0.0.1:0 \
  --agent-instance dev-sl1b --access-file "$VERA_ROOT/.scratch/access.json" \
  --m3-worktree-base "$VERA_ROOT/.scratch/m3-worktrees" \
  --m3-target-repo "$VERA_ROOT/modules/vera-router" \
  --m3-verify-manifest "$VERA_ROOT/.scratch/verify-manifest.json" \
  --m3-file-tier workspace-write --m3-network-tier none \
  --m3-shell-write-domain internal/admission --m3-shell-backend podman
```

写域必须同时被任务 `write_set.allow` 的目录规则覆盖，否则每个 shell 调用在策略面得到 `FORBIDDEN_WRITE_DOMAIN`（真实拒因，但拿不到执行证据）。真实 provider 调用、证据包与预算由 S5 承担，本仓 #473 只做 host 启用面，零 provider、零真实 run。

**已知缺口（#468 S4 已关闭部分见下节）**：S4（#468）已把权限档位闭集、统一 8 类拒因（含 precheck 阶段的
结构化拒因与独立 `hint`）、deny/suspend/allow 写 signal_log、拒绝不消耗工具轮次预算、shell 写域与任务
WriteSet 取交、dev host 档位 flag 合入本仓。仍属后续：execve 级第二层拦截、allowlist egress 实现、shell
写域内逐文件 exclude 过滤（挂载粒度）、#93/#94 的输入/输出侧扫描。**turn 级 Stop 已在 #477 接通**：Stop 取消
run 级 ctx，正在执行的 shell 走 kill + drain + `rm -f`（见上节）。此外 shell 命令能读取容器内可见的**已跟踪**工作区文件（因此读取敏感
文件并把内容带回 stdout 不受 M2 只读工具 hard-exclude 策略约束），输出侧泄露检测属 #94；本票不承诺输出侧
防护，也未接真实 provider。

## Execution permission tiers and refusal interface (M3 task-bound, development only)

SL1-b 的执行期权限档位（#468，S4）把「能读什么/能写哪里/能执行什么」变成**可判定数据结构**，并让 M3
任务 run 的**所有工具调用（读/写/shell）在同一处判定**：`internal/devhttp` 的 `m3ToolPolicy` 实现
`runflow.ToolPolicy`，在 runflow precheck 阶段（工具已注册、canonical、permit 覆盖、shape 合法之后）
调用 `internal/execpolicy.Decider`；判定只决定，不执行、不改参（ADR-059 Q6），沙箱只做 enforcement 与
`full|partial` 事实上报。

### 三轴闭集与默认档位

| 轴 | 闭集取值 | 本阶段 | 说明 |
|---|---|---|---|
| 文件效应 | `read-only` / `workspace-write` / `danger-full-access` | 仅前两者 | `danger-full-access` 永不下发 provider（启动即拒） |
| 网络 | `none` / `allowlist` / `full` | 仅 `none` 可启动、可执行 | `allowlist` 留在闭集词表用于显式报错，但本阶段**没有** egress enforcement，`Tiers.ValidateForHost` 以 `ErrTierNotSupported` 拒绝它，宿主启动非 0 退出且 stderr 指明不支持；不静默映射为 `none`；`full` 同样启动即拒 |
| 进程/宿主可见性 | `shared-host` / `isolated` | 仅 `shared-host` | Phase 2 单机；`isolated` 启动即拒，process enforcement 恒 `partial` |

- 无任务合同 → 默认 `read-only` + `none` + `shared-host`；`workspace-write` 只由任务合同（M3 打开任务时
  显式给出的 WriteSet）授予，并带写域。M3 任务 run 的默认档位 = 任务合同派生的 `workspace-write`
  （日志注明 `derived`）；宿主可用 `--m3-file-tier read-only` 降档。
- 单轴声明不重置其他轴：`--m3-file-tier`/`--m3-network-tier` 以任务合同基线为底、只覆盖非空轴；只声明
  `--m3-network-tier` 不会把 file 轴静默降成 `read-only`（`execpolicy.OverrideTiers` + 启动行断言测试）。
- **声明的档位是判定面上限，不是工具可见性过滤器**：任务合同的工具面仍然可见，跨档调用在策略面得到闭集
  拒因（read-only 档位下写 → `APPROVAL_REQUIRED`（policy 轴、suspend、`escalation=true`），shell →
  `FORBIDDEN_TOOL`）并留审计事件；拒因把逐轴 enforcement 事实透传到模型可见 synthetic error 与 runflow 的
  **进程内** `tool_call.settled` 记录（仅非 PG/SQLite 旧路径：M3 任务 run 的 store 是内存实现，重启即丢）；**PostgreSQL EJ-3 路径**的 run facts（含 `tool_call.settled`）由 ExecutionJournal 同事务提交并镜像旧读取面，`partial` 在拒绝路径上也可见；durable 审计事实仍是 PG `signal.signal_log`（outbox 投影）。降档依旧是 fail-closed。
- **拒因边界**：8 码是**判定面（policy face）**的拒因闭集；runflow 生命周期级拒绝（未注册/未授权工具、
  malformed 或超量 proposal、Stop/过期重放）保留自己的有界 reason 码，不伪装成 8 码之一。只有当调用进入
  策略面（工具已注册、canonical、shape 合法）时，跨档/越界才会得到闭集 code。
- 组合失败的显式性：不在闭集、`danger-full-access`、`network allowlist`、`network full`、`process isolated` 都在启动时
  显式失败（非 0 退出并打印原因），绝不静默映射成更弱的值或忽略为 `not_configured`。

### 单一判定面与判定顺序

`m3ToolPolicy.Decide` 是 M3 任务 run 的唯一判定面；宿主适配器把编译期工具映射成闭集 effect
（read/write/execute/network），shell 的结构判定复用 `shelltool.Check`（只校验，不执行）。
判定顺序固定、可机械断言：

| 顺序 | 输入 | 结果 |
|---|---|---|
| 1 | 档位声明不可读/不在闭集 | `POLICY_UNAVAILABLE`（fail-closed） |
| 2 | `danger-full-access` | `POLICY_UNAVAILABLE`（永不下发） |
| 3 | 未知工具/未知 effect | `REFUSED_UNKNOWN`（fail-closed） |
| 4 | read | 允许（read-only/workspace-write 都可读） |
| 5 | write | 档位不是 workspace-write → `APPROVAL_REQUIRED`（policy 轴：越档需人类批准；本宿主无批准通道 → 不执行、`escalation=true`）；目标不在任务写域/逃逸 → `FORBIDDEN_WRITE_DOMAIN` |
| 6 | execute（shell） | 档位不允许 → `FORBIDDEN_TOOL`；声明网络档位非 `none` → `NETWORK_DENIED`；写域未被任务写域覆盖 → `FORBIDDEN_WRITE_DOMAIN`；沙箱不可用 → `SANDBOX_UNAVAILABLE`（不降级裸执行） |
| 7 | network | 任何非 `none` 档位 → `NETWORK_DENIED`（本阶段无 egress enforcement） |

**判定面后禁改参**：runflow 交给策略的是 canonical 参数的**副本**（`kernel/runflow/toolcall.go`
`checkProposal.Arguments`），策略无法改动将被执行的参数；shell 的 sandbox spec 也只由已校验的 argv
确定性派生。写测试（`TestPolicyCannotMutateTheExecutedArguments`）钉住这一点。

**路径语义分层（AC 可核）**：策略面是**词法**判定，覆盖 `..`、绝对路径、Windows drive path 与 NUL；
`junction`/`symlink` 的解析越界在执行边界由 `m3workspace.resolveWritePath` 的 real-path 双查拒绝
（`CodeSymlinkEscape` → runflow `unavailable/root_outside`）。该 AC 的「junction/symlink 越界」锚在**执行层**：
`internal/m3workspace/path_symlink_test.go` 覆盖真实 symlink 文件/目录/别名三种逃逸；S4 另加
`TestM3PolicySymlinkEscapeIsDeniedAtTheExecutionBoundary`（host 真实 executor；Windows 下用 `mklink /J`
junction 回退，宿主建不了 link 时显式 SKIP）证明「策略词法放行 → 执行层 real-path 拒绝、worktree 外零写入」。

### 拒因闭集（8 码，机读）

每个拒因带 `code` / `axis` / `action` / `target` / `scope` / `message` / `hint` / `escalation` /
`audit_event_id` / `enforcement`；`hint` 是判定面确定性生成的机读改写 token（不是模型猜测），
`enforcement` 是同一次判定的逐轴 enforcement 事实（partial 在拒因上也可见，不只藏在已执行输出里）。

| code | axis | 触发 | 默认行为 | escalation |
|---|---|---|---|---|
| `FORBIDDEN_WRITE_DOMAIN` | file | 写/删除目标越出任务写域（含 `..`、绝对路径、drive path 逃逸）；shell 写域未被任务写域目录规则覆盖 | 拒 | 否 |
| `FORBIDDEN_TOOL` | policy | 工具不在本档位可授予集合；shell 命令命中编译期命令拒绝表（shell 解释器、launcher、网络抓取器等） | 拒 | 否 |
| `NETWORK_DENIED` | network | 判定面收到非 `none` 声明的网络效应，或请求网络效应而本阶段无 allowlist/full enforcement（宿主启动门已先拒绝 allowlist/full，正常宿主路径不可达；闭集判定层仍保留该码作兜底） | 拒 | 否 |
| `SANDBOX_UNAVAILABLE` | enforcement | 沙箱后端 probe/启动失败/未就绪 | 拒（不降级） | 是 |
| `APPROVAL_REQUIRED` | policy | 越档（如 read-only 档位下的写）等高风险操作需人类确认 | 挂起；本开发宿主无批准通道，故关闭为不执行（`escalation=true`） | 是 |
| `INVALID_REQUEST` | input | 参数/schema/命令结构不合法（结构性拒） | 拒 | 否 |
| `POLICY_UNAVAILABLE` | policy | 策略不可读、host 无写合同、决策无法写审计；均 fail-closed | 拒 | 是 |
| `REFUSED_UNKNOWN` | policy | 未分类的拒绝（兜底） | 拒 | 是 |

- 未列出的情况不新造 code：归 `REFUSED_UNKNOWN` 并记审计；host 返回结构不完整**或 code 不在闭集**的拒因
  会被 runflow 转成 `REFUSED_UNKNOWN`（kernel 侧 `ToolRefusal.Valid` 校验闭集 code/axis），不会被当成放行。
- 拒因进入 runflow 的 `tool_call.settled` 记录与成对 synthetic result（`error` 内新增
  `axis`/`target`/`scope`/`hint`/`escalation`/`audit_event_id`/`enforcement` 字段），模型看到的就是机读
  拒因。口径：非 PG/SQLite 旧路径的 task-bound M3 run 用进程内 `runflow.MemoryStore`，这些 call 记录**重启即丢**、不是 durable
  事实；PostgreSQL EJ-3 路径的 run facts 经 ExecutionJournal 持久化（同事务 mirror 到旧读取面）；durable 审计事实是 PG `signal.signal_log`（见下节与 `TestSignalPolicyAuditPostgres` / EJ-3 journal 腿）。
- **拒绝不消耗工具轮次预算**：**全部调用都是在执行前被拒**的一轮不计入 `MaxToolRounds`（ADR-059 Q3
  「拒绝不耗重试预算」）；含 expired 重放、cancel 或未确认执行（`unknown`）的轮次不属于「全拒」，照常消耗
  正常轮次预算。另设 `MaxRefusedToolRounds`（默认 4）作为绝对终止上限，防止模型无限提交被拒调用；任一上限
  达到时 turn 以 `tool_round_limit` fail-closed。

### 审计（deny / suspend / allow 写 signal_log）

每次判定写一条 `signal.signal_log` 行（`internal/devhttp/m3audit.go`）：payload 为扁平审计元数据
（`event`/`status`=decision/`code`/`axis`/`tool`/`target`/`scope`/`decision`/`audit_event_id`/
`escalation`/`enforcement`/`tiers`），`audit_event_id` 同时是 signal id，因此拒因里的 id 直接指向审计链；
每个任务一条 policy trace（topic=`execution-policy`，priority P1），无正文/命令输出/凭据。`tiers` 是
`execpolicy.Tiers.String()` 的 canonical token（`file=... network=... process=...`），既有 11 键与
`enforcement` 取值不变。

**EJ-3 journal-backed PostgreSQL 路径**：上面经 `m3audit.go` 的同步写只保留给非 PG 旧路径；`M3HostConfig.Journal` 装配时不再构造该 writer。`m3JournalPolicy` 把真实 `m3ToolPolicy` 的纯判定转成 task case stream 上的 `policy.decision` fact（`audit_event_id` 由 journal 事务内生成并由 outbox 投影到 `signal.signal_log`），host/task 两级 `policy.tier_declared` 也是同一条 journal 链上的 fact（host 在独立 `vera-agent-host` scope 的新 trace；task 为 task case stream 首条 fact，早于首个 decision）。allow/deny/suspend 都先提交 fact 才生效，提交失败（D6）run fatal 且 allow 不执行；投影失败只留 outbox gap，不改决定。真实 PG 腿 `TestJournalPGM3SingleChain`、`TestJournalPGM3PolicySuspendAndCommitFailure`、`TestJournalPGM3AuditGapKeepsState`、`TestJournalPGPolicyTierDeclarations` 固定这些语义，旧非 PG 负例/边界证据仍保留。

- **不可静默降级**：allow 决策写审计失败（或无 sink）→ 该调用转为 `POLICY_UNAVAILABLE` 拒绝，不产生
  「无审计的放行」；deny 决策的审计写失败保留拒绝并在宿主日志记显式 audit gap。
- 未配置 PostgreSQL signal_log 时，M3 宿主使用**有界内存**审计（启动日志明写
  `execution policy audit: in-memory only ...; deny/suspend/allow decisions and tier declarations are NOT durable`），
  不伪装成 signal_log 写入；任务 close 时用 `MemoryAudit.Stats()` 打印 `retained/dropped`（进程级、非任务级），
  被丢弃的事件不会静默。档位声明行（启动）与任务绑定声明行也走同一个有界环形 sink，同样不 durable。
- **payload 白名单只增 `tiers` 一键**：`internal/signallog/payload.go` 的 `payloadAuditKeys` 只新增
  `tiers`（扁平标量；doc19 §六 metadata 注释）。`CheckPayload` 拒绝非 canonical/非闭集的三轴值
  （缺轴、乱序、多轴、非字符串、闭集外值、未知键均 `ErrPayloadRejected`），不新增其它白名单键。
- **档位声明行（`event=execution_policy_tier_declared`；以下为 legacy 非 PG `m3audit`/内存 sink 路径，PG EJ-3 的 `policy.tier_declared` fact 见上）**：payload 形状为
  `event`/`status="declared"`/`scope`/`audit_event_id`/`tiers`（不带 decision/code/axis/tool/enforcement）。
  - host 启动（`NewHandler` 构造时）写一条 host scope = 有界字面量 `vera-agent-host` 的声明行，内容是启动
    生效档位；配置了 PostgreSQL/durable sink 时写失败 → **启动 fail-closed**（`NewHandler` 返回错误、
    进程启动退出非 0）；无 PG 时写有界内存 sink 并在启动行明示 `NOT durable`。
  - 任务 open 时把当前生效档位冻结为 `m3TaskState` 的只读快照（此后无更新路径），并先装配任务绑定
    run 服务、成功后才写一条 scope=`m3-task/<taskID>` 的声明行：与任务 decision 共用同一个 sink 的
    同一 trace；新任务实例的声明 `trace_seq=1` 先于该实例首条 decision（`trace_seq>=2` 为 decision）。
    同一 `taskID` 关闭后在进程内重用会沿用同一 scope/trace（本阶段未阻止复用，属已知边界）；
    `GET /m3/tasks/{id}` 的 `task.tiers` 返回该快照 canonical token。配置了 durable sink 时声明写失败
    → **任务 open fail-closed**（关闭已装配的 run 服务、503 `unknown`，
     `kind=m3-task`/`stage=storage`，清理 worktree、不发布任务、释放 task id 预留）；无 PG 时写同一
    `NOT durable` 内存 sink。run 服务装配失败发生在声明写入之前，不会留下孤儿任务声明。
    **（legacy 非 PG 路径）不新增任务表/持久化 schema/迁移**：该项任务状态仍为进程内，重启即丢（PostgreSQL EJ-3 路径已由 v11 创建、v12 scope 隔离的 `agent.cc_tasks` 与 journal case facts 持久化）；
    请求体不能提供 `tiers`（未知字段 400）。
  - 声明行是**当前生效档位的留痕**：不强制 old/new、actor、原因；跨重启按追加声明行 `created_at`
    时序重建；**不是未来的撤销/强制收紧豁免**，本阶段也**没有 runtime 热升/降档 API**，快照不代表
    权限变更已生效（归独立后续热升降档决策票）。
- **PG 端到端证据**：`TestSignalPolicyAuditPostgres`（PG-gated，无 `VERA_TEST_PG_DSN` 显式 SKIP）用真实
  `signallog.Writer` 写 suspend/deny/allow 三行并回读 `signal.signal_log`，断言 signal id = audit event id、
  同一 trace 的 seq 1..3、payload 字段齐全且含同一 `tiers` token、enforcement 带 `file=partial`/
  `process=partial`。`TestM3TierDeclarationsPostgres` 走真实 host 启动 + 任务 open + read_file 判定，回读
  host 声明行（`signal_id=audit_event_id`、`trace_seq=1`）、任务绑定声明行（`trace_seq=1`、同 decision
  trace）、decision 行（12 键、`tiers` 一致、`enforcement` 保留）并断言与任务视图 `tiers` 一致；
  `TestM3TierDeclarationFailClosedPostgres` 用真实 PG 连接关闭验证启动与任务 open fail-closed；
  `TestM3TierStartupDeclarationsFromDifferentFlagsPostgres`（`cmd/vera-agent-dev`，PG-gated）用两次不同
  `fileTier` 配置的 host 装配/启动（`read-only` 与空值派生 `workspace-write`；经 `selectM3SurfaceForHost`
  与 `devhttp.NewHandler`，不经过 CLI flag 解析），回读两条不同 `tiers` 的 `vera-agent-host` 声明行且
  `created_at` 先后可辨。
  本地完整 PG 门禁以 `-p 1` 显式运行 `./internal/devhttp` 与 `./cmd/vera-agent-dev`
  的上述四个 PG 用例（`TestSignalPolicyAuditPostgres`、`TestM3TierDeclarationsPostgres`、
  `TestM3TierDeclarationFailClosedPostgres`、`TestM3TierStartupDeclarationsFromDifferentFlagsPostgres`），
  要求全部 `--- PASS`，出现 `--- SKIP` 或缺任一 PASS 即判红。
- **非 PG 负例/边界证据**（`internal/devhttp/m3tier_audit_test.go`）：`TestM3TierDeclarationStartupFailClosed`
  与 `TestM3TierDeclarationTaskOpenFailClosed` 用可注入失败的 sink 证明启动与任务 open fail-closed 且
  worktree 清理/预留释放；`TestM3TierDeclarationWithoutPostgresIsBoundedNonDurable` 证明无 PG 启动行
  明示 `NOT durable` 且环形 sink 到上界后丢弃最旧事件；`TestM3TaskSnapshotIsReadOnlyAndProcessLocal`
  证明快照打开后不再随 host 配置变化、重启丢任务、请求体不能传 `tiers`；
  `TestM3TierDeclarationClosedSetIsCheckedBeforeWrite` 证明非闭集 token 写前就被拒。
  `TestM3TierDeclarationPayloadsPassTheSignalLogGuard` 直接调用 `signallog.CheckPayload` 验证
  declaration 与 decision 两种 payload 均被守卫接受（返回 nil），并验证非 canonical `tiers` 变异被拒。
- 拒因 `code`/`axis`/`target`/`scope`/`decision`/`audit_event_id` 字段与既有输入/输出侧审计共用（payload 白名单只
  扩入 `tiers` 一键）；输入侧扫描与输出侧内容分类不在本票范围。

### 保障等级声明（逐轴承诺/不承诺 + enforcement）

| 轴 | 本阶段承诺 | 明确不承诺 | enforcement 事实 |
|---|---|---|---|
| 文件 | 读写在任务写域内；写域外一律拒；`danger-full-access` 不下发 | 不承诺跨用户/跨进程隔离，不承诺已删文件可恢复 | 无 shell 挂载时 = `full`（容器 bind mount + 逐文件写域判定）；shell 挂载在档位允许其真正执行时（workspace-write + network `none`）才是活的目录粒度边界、**逐文件** exclude/hard-deny 过滤不可执行 → 报 `partial`；read-only 下 shell 调用在执行前被拒，文件轴仍 `full`（allowlist 宿主启动即拒，不存在可启动路径） |
| 网络 | 默认 `none`；sandbox `--network none` | 不承诺 allowlist/DNS 级拦截、不承诺防数据外带 | `none` = `full`；`allowlist` 在宿主启动期被 `ValidateForHost` 拒绝（`ErrTierNotSupported`），不存在可启动的 allowlist 宿主路径；`full` 启动即拒 |
| 进程/资源 | 超时/取消即 kill 容器并清理；输出有上限 | 不承诺内核级隔离/防逃逸（Phase 2 恒共享宿主） | 恒 `partial`，如实上报；需要绝对边界的消费方经 `RequireAbsoluteBoundary` 必被拒 |
| 清理 | 任务结束/失败清理临时 worktree 与容器 | 不承诺崩溃后必然清理（启动时尽力 sweep） | 尽力而为 = `partial`，按实际结果上报 |

`partial` 进审计事件与**拒因**的 `enforcement` 字段（`internal/execpolicy/guarantee.go` 的
`EnforcementStatement`，`Decider.FilePartial` 由「是否暴露目录粒度 shell 挂载」决定），也进已执行 shell
输出的 `enforcement`。

**消费方义务（绝对边界必须先过检查）**：任何需要绝对边界的消费方必须先调用
`execpolicy.RequireAbsoluteBoundary(guarantees, requiredAxes...)`，传入生效的 typed `[]Guarantee`（如
`Guarantees(tiers, FileMountPartial(...))`）与所需轴；该纯函数只读 typed `Enforcement` 事实，不解析展示字符串。
任一被要求轴不是 `full` 即返回可 `errors.Is(err, execpolicy.ErrBoundaryNotAbsolute)` /
`var boundaryErr *execpolicy.BoundaryError; errors.As(err, &boundaryErr)` 判定的错误，并由 `BoundaryError.Axis` / `BoundaryError.Enforcement`
指明轴与实测事实；消费方遇 `partial`（或缺失/未知事实）**必须拒绝或上抛，不得当 `full` 用，也不得降级要求**。
`process=partial` 恒被拒，仅所有被要求轴都是 `full` 才返回 nil；未列任何 required 轴是 fail-closed 错误
（`ErrBoundaryRequirementEmpty`），不是空通过。本阶段所有面 `process` 恒为 `partial`，不存在 process 轴为 `full` 的声称；
OS 隔离仍挂 ADR-051 观察项（ADR-068 §六 / ADR-064 §五），本项不交付真实进程隔离，也不新增伪生产消费方。

### 能力披露（七字段）

每项能力按 `声明 / 生效档位`、`已实现且可机械核验`、`未承载或限制`、`enforcement 事实`、
`消费方要求`、`证据锚`、`未来归属` 七个字段披露。证据锚只列公开测试名或本仓可复跑的真实读数，
不引用私有批次文档或路径。

#### network allowlist

| 字段 | 内容 |
|---|---|
| 声明 / 生效档位 | `network=allowlist` 保留在三轴闭集词表；本阶段**不可启动、不可生效**，宿主启动期由 `Tiers.ValidateForHost` 以 `ErrTierNotSupported` 拒绝，不静默映射为 `none` |
| 已实现且可机械核验 | `Tiers.ValidateForHost` 拒绝 allowlist 与 full 网络档；dev host 在裸 flag、带 shell 配置与 read-only+allowlist 组合下均启动即拒；`internal/execpolicy`、`internal/devhttp`、`cmd/vera-agent-dev` 的启动拒绝测试锚定；宿主启动行断言测试锚定可启动档位只有 `none` |
| 未承载或限制 | 没有 allowlist 目的地声明/解析、DNS 或连接级过滤、任何 egress enforcement；不存在「以 allowlist 启动后再逐调用 `NETWORK_DENIED`」的可运行宿主路径；判定层对非 `none` 网络档仍保留闭集 `NETWORK_DENIED` 作为防御性兜底 |
| enforcement 事实 | `network=none` 时网络轴为 `full`（sandbox `--network none`）；allowlist 与 full 无可执行 enforcement，宿主启动即拒，不声称任何部分网络边界 |
| 消费方要求 | 不得把 allowlist 当作可启动档位、成功目标或当前承诺；需要无网络执行时声明 `none`；需要绝对边界的消费方必须经 `RequireAbsoluteBoundary` 检查，不得把非 full 的网络事实当 `full` 用 |
| 证据锚 | 公开测试：`TestTiersValidateForHostRefusesWhatThisPhaseCannotEnforce`（`internal/execpolicy/policy_test.go`）、`TestSelectM3SurfaceRefusesNetworkAllowlistTier`、`TestRunRefusesNetworkAllowlistTier`、`TestM3HostConfigAllowlistIsRefusedAtStartup`；真实进程读数：最终提交上 `vera-agent-dev` 带 `--m3-network-tier allowlist` 非 0 退出，stderr 含 `network "allowlist" is not enabled`（及带 shell/read-only 组合的同类读数） |
| 未来归属 | allowlist egress enforcement 不在本阶段交付；是否引入、形状与边界由独立后续决策与合同确定，当前闭集词表不构成未来规范 |

#### process 隔离

| 字段 | 内容 |
|---|---|
| 声明 / 生效档位 | 本阶段 process 轴恒 `shared-host`；`isolated` 在宿主启动期被 `ValidateForHost` 以 `ErrTierNotSupported` 拒绝；不存在可启动的 `process=isolated` 或 `process=full` 档位 |
| 已实现且可机械核验 | `RequireAbsoluteBoundary` 只读 typed `[]Guarantee` 的 `Enforcement` 事实，拒绝任何非 `full` 的必需轴（`errors.Is(err, ErrBoundaryNotAbsolute)` / `errors.As` 取 `*BoundaryError` 的 `Axis` 与 `Enforcement`），空要求 fail-closed 为 `ErrBoundaryRequirementEmpty`，不解析展示文本；`Guarantees` 对所有生效授权给出 `process=partial` |
| 未承载或限制 | 不承诺内核级/命名空间隔离、防逃逸或跨进程边界；一次性 podman 容器不改变 `process=shared-host` 的事实；`RequireAbsoluteBoundary` 只是消费方 fail-closed 守卫，不交付隔离机制；本阶段不新增伪生产消费方 |
| enforcement 事实 | process 恒 `partial`（真实 podman 允许执行的 shell 输出 `enforcement.process=partial`，notes 含 `process_isolation_is_shared_host`；审计事件与拒因同口径）；cleanup 在未确认移除容器时为 `partial` |
| 消费方要求 | 任何需要绝对进程边界的消费方必须先调用 `RequireAbsoluteBoundary(guarantees, requiredAxes...)`；遇到 `partial`、缺失或未知事实必须拒绝或上抛，不得把 `partial` 当 `full` 用，也不得降级 required 轴 |
| 证据锚 | 公开测试：`TestRequireAbsoluteBoundaryRejectsPartialAxes`、`TestRequireAbsoluteBoundaryIgnoresDisplayText`、`TestRequireAbsoluteBoundaryOnProductionGuarantees`（`internal/execpolicy/boundary_test.go`）；真实 podman 读数：`enforcement.process=partial`、notes `process_isolation_is_shared_host`、容器清理确认 `cleanup.container_removed=true` |
| 未来归属 | 真实 OS 级隔离仍属 Phase 2 / ADR-051 观察项（ADR-068 §六 / ADR-064 §五）与独立后续决策；本阶段不交付，也不把 `partial` 的未来实现写成本期承诺 |

#### runtime 热升/降档

| 字段 | 内容 |
|---|---|
| 声明 / 生效档位 | 档位是**启动期静态声明**（host flags / `M3HostConfig.Tiers`）；任务 open 时冻结只读档位快照并写声明行；本阶段没有 runtime 热升/降档 API、审批流、old/new/actor/reason 字段或在途 run 语义 |
| 已实现且可机械核验 | host 启动写 `execution_policy_tier_declared`（scope=`vera-agent-host`）；任务 open 在 run 服务装配成功后写同 scope `m3-task/<taskID>` 声明行（新任务实例 `trace_seq=1` 先于首条 decision）；每条 decision payload 带 canonical `tiers`；任务视图 `tiers` 返回 open 时快照且请求体传 `tiers` 被拒 400；durable sink 写声明失败使启动/任务 open fail-closed；无 PG 走有界内存 sink 且启动行声明 NOT durable；`signallog.CheckPayload` 接受两种 payload 并拒绝非 canonical `tiers` 变异 |
| 未承载或限制 | 不提供运行时升/降档、权限撤销、强制收紧豁免、审批或原因记录；快照是 open 时的审计记录，不是永久授权，也不豁免后续撤销/收紧（本阶段无此类机制）；（legacy 非 PG 路径）任务表仍进程内、不持久化、重启即丢；PG EJ-3 任务经 v11 创建、v12 scope 隔离的 `agent.cc_tasks` + journal case facts 持久化；同一 `taskID` 关闭后重用会沿用同一 scope/trace（已知边界，未阻止复用）；无 schema/迁移变更 |
| enforcement 事实 | 档位是判定面上限而非工具可见性过滤；任务 open 后的 decision payload 与任务视图携带同一 canonical token；声明行不含 `decision`/`code`/`axis`/`tool`/`enforcement`，不声称 enforcement 随声明变化 |
| 消费方要求 | 不得把声明行或快照当作权限变更已生效或未来撤销的豁免；变更档位需在 host 启动时声明；需要绝对边界或权限变化保证的消费方必须等待独立未来合同，不能依赖不存在的运行时 API |
| 证据锚 | 公开测试：`TestM3TierDeclarationsAndSnapshotThroughTheHost`、`TestM3TaskSnapshotIsReadOnlyAndProcessLocal`、`TestM3TierDeclarationStartupFailClosed`、`TestM3TierDeclarationTaskOpenFailClosed`、`TestM3TierDeclarationWithoutPostgresIsBoundedNonDurable`、`TestM3TierDeclarationClosedSetIsCheckedBeforeWrite`、`TestM3TierDeclarationPayloadsPassTheSignalLogGuard`；PG-gated：`TestM3TierDeclarationsPostgres`、`TestM3TierDeclarationFailClosedPostgres`、`TestM3TierStartupDeclarationsFromDifferentFlagsPostgres`（本地 PG 门禁显式要求 PASS、SKIP 判红） |
| 未来归属 | runtime 热升/降档、权限撤销与审批属独立后续决策票与合同（不属于 Phase 2 本期静态规范）；本层静态声明不构成未来规范或豁免 |

### 配置入口（不写密钥）

| 入口 | 说明 |
|---|---|
| `--m3-file-tier` | `read-only` / `workspace-write`；空 = 保留任务合同基线 `workspace-write`（无合同默认 read-only） |
| `--m3-network-tier` | `none`（可启动）；空 = 保留基线 `none`。`allowlist` 仍在闭集词表但宿主启动期即被拒绝（`ErrTierNotSupported`，非 0 退出、stderr 指明不支持），不静默映射为 `none`；`full` 同样拒绝 |
| `--m3-shell-write-domain` | shell 的 `workspace-write` 写域（task-worktree-relative，必须在 `--m3-target-repo` 中存在）；空 = 不启用 shell（#473） |
| `--m3-shell-backend` | `none`（默认）/ `podman`；仅 `podman` 实现；启动 probe 失败即 fail-closed（#473） |
| 单轴声明 | 以任务合同基线为底只覆盖非空轴；只声明 network 不会把 file 轴降成 read-only（`OverrideTiers` + `TestSelectM3Tiers` 四情形断言） |
| `M3HostConfig.Tiers` / `M3HostConfig.Audit` | 宿主配置层入口（进程模型/测试用）；`Tiers=nil` 取任务合同派生默认，`Audit=nil` 回退有界内存审计（启动行明示 `NOT durable`）；配置 durable sink 时 host 启动声明写失败使 `NewHandler` 返回错误（启动 fail-closed），任务 open 声明写失败返回 503 `unknown/m3-task/storage` |
| 启动日志 | `M3 host surface: enabled (...); execution policy: tiers ...; execution policy audit: ...; M3 shell tool: enabled 或 disabled ...`（shell 行始终声明，含写域/backend/逐轴 enforcement；audit 行无 PG 时为 `in-memory only ... NOT durable` 且点名 tier declarations，durable 时为 `durable (... plus host and task tier declarations)`） |

已知 partial / 未做：allowlist egress 实现（当前宿主对 allowlist 启动期拒绝，不交付该能力）；execve 级第二层拦截；shell 写域内逐文件 exclude 过滤（挂载粒度，
已按 partial 上报）；M2 主 service 只有只读工具（read-only 结构性成立，未接同一策略对象）；turn 级 Stop
已能取消在跑 shell（#477，可选 `ContextToolExecutor` seam，既有 executor 行为不变）；#93/#94 的输入/输出侧扫描；
真实 provider run 与 acceptance 由 S5 承担。
**设计 §3.5「升档/降档留痕」的当前边界**：档位仍是**启动期静态声明**
（host flags / `M3HostConfig.Tiers`），无 runtime 热升/降档 API、无审批流、无 old/new/actor/原因、无在途
run 语义。已落地：启动行声明 + `signal_log` host 启动声明行（scope=`vera-agent-host`）+ 任务 open 时
只读档位快照（进程内、任务视图 `tiers` 可见、不持久化、不是撤销豁免）+ 任务绑定声明行
（scope=`m3-task/<taskID>`、同 task trace、先于首条 decision）+ 每条 decision payload 的同一
`tiers` token；无 PG 时有界内存审计与启动行 `NOT durable` 如实声明；`tiers` 是 payload 白名单唯一新增键。
**不新增任务表/持久化 schema/迁移**；跨重启按追加声明行时间序重建历史。未来运行期热升/降档与权限撤销
必须另定合同（独立后续决策票），本层静态合同不构成未来规范或豁免。



## Agent group run (development only, PostgreSQL only)

阶段 3（ADR-053）的最小 agent group：一个确定性主管 + 固定 2 个 worker，同步完成
dispatch → 执行 → collect → 聚合，并把组内每条消息写进**调用方 trace** 的
`signal.signal_log` 子树、把进度/结果写回 `exec.task_plans`/`exec.task_steps`。
实现位于顶层包 `group/`；本节的 HTTP 面只是开发宿主对它的进程外入口。

### 启用与宿主配置（请求体不能放宽）

只有同时满足以下条件才启用；任一不满足则整面显式 `503 refused/not_configured`：

| 条件 | 来源 |
|---|---|
| 显式开发 opt-in | `--dev-unauthenticated`（既有要求） |
| 组 workspace root（绝对路径） | `--group-workspace-root` |
| worker-1 读的 workspace 相对文件 | `--group-file-a` |
| worker-2 读的 workspace 相对文件 | `--group-file-b` |
| PostgreSQL 后端（signal_log 写入 + `exec` 层） | `VERA_AGENT_PG_DSN` + `vera-agent-maintain -migrate`（schema v8） |
| 能力治理（worker 只读工具同样需要 grant） | `VERA_AGENT_CAPABILITY_MODE=required` + 同一 PG 的 `capability` schema 显式 `capability migrate` + 对 `read_file`（及暴露的 `list_files`/`search_text`）显式 `capability review` / `capability grant`（scope 必须等于 access file 的 scope，例如 `dev:local`） |
| 模型调用 | 既有 Router 环境变量（`VERA_AGENT_ROUTER_*`），由 managedcall 适配 |

- **SQLite bootstrap 路径显式不启用**：bootstrap 没有 `exec` 层也没有 signal schema，组无法
  审计也无处落进度，因此该面在 SQLite 上必须 fail-closed（不注册/503），不会静默成功。
- workspace root、两个文件、permit scope、模型都来自宿主配置；请求体**只**有
  `trace_id` 与 `goal`。两个 roster 文件在启动时校验为 root 内的可读普通文件。
- 启动日志（S3/驱动用它做 setup 断言）：
  - 启用：`group run: enabled (development-only, synchronous; workers=2, worker_timeout=1m30s; PostgreSQL exec layer and signal audit)`（逐字保持，主仓 `scripts/acceptance/real_group.py` 的 `GROUP_STARTUP` 用它做 setup 断言）
  - 写超时关系（启用组面时另起一条 bounded 启动行）：`group write timeout: 3m0s (derived from worker_timeout=1m30s)`
  - 未启用：`group run: not configured (<missing flag / backend reason>)`
- `/group/runs` 在**一个 HTTP 请求内同步**跑完整组 run，因此 dev server 的
  `http.Server.WriteTimeout` 由组 worker 超时**推导**（`worker_timeout + 90s 余量` = `3m0s`，
  单一常量，`cmd/vera-agent-dev/main.go`），不是独立的 30s 常量：合法慢 run 不会在结果写出前被
  连接切断。90s 余量覆盖组 join 后的最坏 finalize（worker Stop 5s + step 15s +
  settle/validate/finalize 各 15s，约 65s）。写超时关系走独立的 `group write timeout:` 启动行，
  不改上面那条 S3 验收行；其余路由也使用这个上限。

### HTTP 面

`POST /group/runs`（同样镜像在 `/api/group/runs`）：

```json
{"trace_id":"11111111-2222-4333-8444-555555555555","goal":"read both files and report their contents"}
```

- `trace_id`：调用方生成的 UUID；组**不新开 trace**。非法 UUID → `400 invalid/invalid_trace_id`。
- `goal`：非空、≤4096 字节；非法 → `400 invalid/invalid_goal`。未知字段 → `400 invalid/unknown_field`。
- 宿主在调用组之前，用阶段 2 同形信封代写**外部请求信号**（`client_input_accepted`、
  `source=client`、`destination=vera-agent`、`topic=input`、`parent=NULL`），把 writer 分配的
  `signal_id` 作为组入口的 `parent_signal_id`。**这是对 S3 票面「调用方先写外部请求信号」的
  已知偏离**：Python 驱动没有 Go writer、又不能自开 trace，因此由宿主在调用方给定 trace_id
  下代写；组本身既不新开 trace、也不补写外部信号。外部信号写失败 → `503 refused/unavailable
  group_request_signal_failed`，组不会无审计根运行。

成功与「组真的跑了但 worker 失败/超时」都返回 200，用 `outcome` 区分：

```json
{
  "outcome": "completed",
  "trace_id": "11111111-2222-4333-8444-555555555555",
  "request_signal_id": "0f5f....",
  "plan_id": "9a8b....",
  "step_ids": ["...", "..."],
  "worker_run_ids": ["<worker-1 runflow run id>", "<worker-2 runflow run id>"],
  "aggregate": "worker-1: beta hello\nworker-2: alpha hello\n",
  "outcomes": [
    {"task_id":"worker-1","status":"completed","run_id":"...","content_length":12,"content_sha256":"sha256:..."},
    {"task_id":"worker-2","status":"completed","run_id":"...","content_length":11,"content_sha256":"sha256:..."}
  ]
}
```

- `outcome=failed` 时 `reason` ∈ `worker_failed` / `worker_timed_out`；`plan_id`/`step_ids`
  仍是已落盘的失败事实（plan 终态 `failed`，缺失/失败的 step 记 `failed`）。invalid 请求 →
  400；存储/审计失败 → `503 refused/unavailable group_run_failed`。若 `Runner.Run` 在写出
  任何组内消息前就失败（如 plan 创建/状态更新失败），宿主会先补写下节的终态失败信号再返回
  该拒绝，trace 不会停在孤立请求根。
- `step_ids` 是 `exec.task_steps` 的**追加顺序**（第一个 collect 先落，可能与 roster 顺序不同）；
  `outcomes` 按 roster 顺序。`aggregate` 有界（32 KiB，超出截断），是唯一的正文面。

### signal_log 词汇与父链（AC2 口径）

一次成功组 run 在外部 trace 上恰好 7 条信号，`trace_seq` 由 writer 分配为 1..7（无洞、无重复），
线程/进程不可自算：

| seq | event / status | parent | 说明 |
|---|---|---|---|
| 1 | `client_input_accepted` / `accepted` | NULL | 外部请求信号（宿主代写；`source=client`,`topic=input`） |
| 2 | `task_dispatched` / `dispatched` | seq 1 | worker-1 派发 |
| 3 | `task_progress` / `in_progress` | seq 2 | worker-1 开始（阶段 3 由内存 fabric/主管记录） |
| 4 | `task_dispatched` / `dispatched` | seq 1 | worker-2 派发（与 seq 2 同父，不是链） |
| 5 | `task_progress` / `in_progress` | seq 4 | worker-2 开始 |
| 6-7 | `task_collected` / `completed`\|`failed`\|`timed_out` | seq 2 或 4 | 各自 worker 的回收；成功时带 `content_sha256`/`content_length` |

- 组消息固定信封：`channel_type=agent`、`source=vera-agent`、`destination=vera-agent`、
  `topic=group`、`priority=P1`。
- payload 只含闭集白名单键（`event`/`status`/`reason`/`duration_ms`/`content_length`/
  `content_sha256`），**没有** task/plan/step/worker 键：任务身份只由父链 + `exec` 表表达；
  文件正文、worker 终答与 goal 正文绝不入链。
- `trace_seq` 由 append-only writer 在全局链锁 + per-trace 锁内分配；并发 worker 不会撞 seq，
  但**先后顺序不由调用方决定**，因此不要断言 collect 之间/与 dispatch 的严格 seq 先后（只断言
  树形父链与 1..N 无洞）。
- bootstrap 期组内事件/状态词（`task_dispatched`/`task_progress`/`task_collected`；
  `dispatched`/`in_progress`/`completed`/`failed`/`timed_out`）**尚未冻结**：它们只是本模块的
  Go 字面量，阶段 4 中台接管评审可重定，不要当作闭集或跨阶段冻结词汇。

**失败路径的终态（宿主补写，不是组内消息）**：当 `Runner.Run` 返回错误且本次 run **一条组内
消息都没写**（例如 plan 创建/状态更新在 dispatch 前失败），宿主补写一条 bounded 终态信号：
`event=group_run_failed`、`status=failed`、`reason=group_run_unavailable`、`parent=外部请求
信号`。信封与组消息同形（`channel_type=agent`、`source=destination=vera-agent`、`topic=group`、
`priority=P1`），payload 只有 `event`/`status`/`reason` 三个白名单键。该 trace 因此恰好一个
NULL 根（外部请求信号）且可重建闭合；宿主不会让组自开 trace，也不改组内协议。组已经写出
任何组内消息时宿主不再补写（失败 trace 的既有形状不变）。`group_run_failed` 与
`group_run_unavailable` 属 bootstrap 未冻结词表。

上述「恰好一个 NULL 根」以**一次 run 独占一个调用方 trace** 为前提：宿主每次
`POST /group/runs` 仍写一条外部请求根，同一 trace 的并发/重复使用目前**不被拒绝**，因此不在
本票承诺范围内；需要时由调用方保证 trace 不复用。

### exec 写回（AC3 口径）

- 主管唯一写 `exec.task_plans.status`（`draft` → `in_progress` → `completed`/`failed`）；一次
  run 恰好 1 行 plan。
- 执行 worker 只为自己的结果 `AppendStep`（append-only）：每个交付结果 1 行，共 2 行，`seq` 由
  store 在 per-plan advisory lock 下分配为 1、2，`status` ∈ `done`/`failed`；`result jsonb` 只放
  结构化摘要（`outcome`/`reason`/`content_length`/`content_sha256`/`run_id`），不放正文。
- 主管先取消并**等待所有 worker goroutine 结束**（含它们各自的 step 追加），再做补齐 step、
  `ListSteps` 校验与 plan finalize：因此 `Run` 返回后不会再追加任何 step。主管只为「没有自己
  step 行的未交付 worker」（join 超时、调用方取消、或 worker 的 step 写失败）补一条 bounded
  failed step；已有自己 step 行但结果未被回收的 worker 复用该行，**不重复补**，保证每个子任务
  恰好 1 行、append-only 日志无洞；任何已提交 step 都不会被重写。主管随后 `ListSteps` 读回校验：
  恰好 2 行、`seq` 连续。
- 任何返回路径（含 dispatch / collect / settle / validate / plan 更新失败）都落 plan 终态
  （成功 `completed`，失败或取消 `failed`）；不会留下 `in_progress` 或 `draft` 的 plan。

### 门禁与并发复现

- 常规门禁：`bash scripts/check.sh`（gofmt / vet / test / build；PG 腿无 DSN 时显式 SKIP）。
- 并发实现（`group` 的 transport goroutine/channel、worker 取消与 step 追加时序）的固定复现命令：
  `go test ./group/... -race -count=1`。
- PG 端到端：`VERA_TEST_PG_DSN=... go test ./internal/devhttp -run TestGroupRunPostgresEndToEnd -v`
  （无 DSN 显式 SKIP；计数断言按 plan owner 收窄，不与并发测试包互相干扰）。

### S3 驱动契约（不改 Go 也能写 `scripts/acceptance/real_group.py`）

1. 建一次性 Agent PG 库（不要复用共享库），`vera-agent-maintain -migrate` 到 v8 并 `-check`。
   同时执行 `vera-agent-maintain capability migrate`，并以固定治理 actor 显式 `capability review`/`capability grant`
   授权 `read_file` 等 worker 工具（scope 与 access file 一致）；启动只幂等注册 Release，不自动授权。
2. 用既有 realstack 骨架起栈，Agent 追加宿主参数：`--group-workspace-root <绝对目录>
   --group-file-a <文件名> --group-file-b <文件名>`；Agent 环境变量必须含
   `VERA_AGENT_CAPABILITY_MODE=required` 与 PostgreSQL DSN，并用真实 Router 环境变量；
   否则带工具面的 host 会在监听前启动失败。
   断言 Agent 日志出现 `group run: enabled`；`--setup-only` 阶段 `exec.task_plans`/`task_steps` 计数应不变。
3. 建临时 workspace 目录并放两个文件（例如 `a.txt`/`b.txt`），文件内容就是两个 worker 的预期终答。
4. 调用方生成 trace UUID，`POST <agent_url>/group/runs`，body 仅 `{"trace_id","goal"}`；读响应 JSON，
   记 `trace_id`/`request_signal_id`/`plan_id`/`step_ids`/`worker_run_ids`/`aggregate`/`outcomes`。
5. 读回信号：`SELECT signal_id::text, trace_id::text, COALESCE(parent_signal_id::text,''), trace_seq,
   channel_type, source, COALESCE(destination,''), COALESCE(topic,''), priority,
   convert_from(payload,'UTF8') FROM signal.signal_log WHERE trace_id = '<trace>'::uuid
   ORDER BY trace_seq ASC`（`payload` 是 bytea，必须 `convert_from`）。
   断言：7 行、seq=1..7、seq 1 parent 空且 `client_input_accepted`、两条 dispatch 同父、progress/collect
   父为各自 dispatch、payload 键 ⊆ 白名单且不含两个文件正文/goal/worker 终答、无 secret 形状。
6. 读回执行层：按响应 `plan_id` 查 `exec.task_plans`（1 行、`status=completed`、`goal` 等于请求 goal）
   与 `exec.task_steps`（2 行、`seq`=1,2、`status=done`、`result->>'outcome'='completed'`）。
7. 退出码沿用 realstack：0 证据完整 / 1 run 或断言失败 / 2 setup error（缺 key/DSN/容器、缺 seam、迁移失败）。

组 run 当前是**进程内同步**执行：一个 HTTP 请求跑完整个组；没有 `/runs/{id}/events` 面，读回一律
走响应 JSON + `signal.signal_log` + `exec` 表。

## CapabilityAuthority governed tool surfaces (CA-3/CA-4)

All builtin tool surfaces of the dev host (M2 read-only tools, M3 task-bound
read/write/shell tools and the group worker's read-only tools) are gated by the
independent capability authority (`github.com/VERA-Toolkit/VERA-Capability`,
PostgreSQL schema `capability`). Runtime code consumes only
`contracts.CapabilityAuthorizer`; the composition root (`cmd/vera-agent-dev`)
and the maintenance command are the only places that import the authority
implementation. The static builtin adapter (`internal/capabilitybuiltin`)
projects the seven compiled tools (`list_files`, `read_file`, `search_text`,
`create_file`, `delete_file`, `patch_file`, `shell`) from the owner packages'
exported read-only accessors and supplies the exact `CapabilityToolRef`,
`sub_key=tool:<name>`, tool digest and Release digest. The digest covers the
normalised compiled manifest (capability type, tool name, parameter schema,
output schema where exported, declared error-code set, description, legacy
compiled version and implementation binding); it is a content identity, **not**
a binary-integrity or behavioural proof.

### Required mode and startup

`VERA_AGENT_CAPABILITY_MODE=required` is the only value that allows any tool
surface to start. It also requires `VERA_AGENT_PG_DSN` (the same PostgreSQL
instance; the capability schema is independent of the agent schema), a matching
`capability` schema version and a constructible authority. A missing or
different mode, missing/unreachable DSN, schema mismatch, or `required` without
PostgreSQL fails startup before the listener opens. The SQLite bootstrap path
never attaches the authority: a text-only host without tool surfaces may start
and logs `capability: NOT GOVERNED (tool surfaces disabled; reason=...)`; a
tool-flag host on SQLite fails startup. A governed host logs
`capability: governed (mode=required, schema=4, releases=7)`.

Schema migration and operator seeding (explicit, never automatic review or
grant):

```bash
VERA_AGENT_PG_DSN=... go run ./cmd/vera-agent-maintain capability migrate
# optional: seed/idempotently register the compiled Releases outside startup
VERA_AGENT_PG_DSN=... go run ./cmd/vera-agent-maintain capability seed
# explicit governance writes by the fixed maintenance actors:
VERA_AGENT_PG_DSN=... go run ./cmd/vera-agent-maintain capability review \
  -tool read_file -review-id review-read-1 -verdict approved \
  -rule-version builtin-review/v1 -evidence-digest sha256:<evidence>
VERA_AGENT_PG_DSN=... go run ./cmd/vera-agent-maintain capability grant \
  -tool read_file -grant-id grant-read-1 -scope dev:local \
  -subject-kind role -subject agent-runtime
VERA_AGENT_PG_DSN=... go run ./cmd/vera-agent-maintain capability revoke-grant \
  -grant-id grant-read-1 -revocation-id revoke-grant-read-1 -reason 'operator revoke'
VERA_AGENT_PG_DSN=... go run ./cmd/vera-agent-maintain capability revoke-release \
  -release-id builtin:read_file:builtin.v1 -revocation-id revoke-release-read-1 -reason 'operator revoke'
```

At governed startup the dev host opens the capability schema and checks it
(missing schema, ledger/version mismatch or an unreachable DSN fails startup;
startup never migrates or upgrades the schema) and idempotently
`RegisterRelease`s the compiled builtin Releases with the
trusted registrar actor (`builtin-compiler` / `capability-registrar`). It never
writes a ReviewRecord or a Grant: with no review or grant every tool call is
refused. The runtime caller identity is the host service identity
`service:vera-agent` with role `agent-runtime`; the scope is the trusted
turn/task access scope, never a model/request field. The `review`, `grant` and
`revoke-*` maintenance subcommands use separate fixed governance actors.

### Runtime enforcement order and evidence

- `runflow.NewService` rejects a non-nil `ToolExecutor` without a capability
  authorizer and a valid trusted caller with `ErrCapabilityRequired`.
- `PrecheckToolCall` validates the compiled tool and arguments first, then (in
  `executor.Validate` order, before `policy.Decide`) resolves the exact ref via
  `ToolCapabilityResolver` and calls `Authorize` once. A missing/malformed
  resolver, authority error or malformed allow decision fails closed as
  `unavailable/capability_unavailable`; a closed `Allowed=false` decision is
  `denied/capability_denied`. Neither calls the policy face nor the executor.
  Only an allow reaches `ToolPolicy.Decide` and admission.
- The permit (`ToolPermit.Tools`) stays an upper bound and is checked before the
  authority. An authority allow never widens the permit, WriteSet, tiers or
  sandbox policy.
- At the action admission point (`settleToolCall`, before tool counters,
  journal intent and `executeTool`) the same proposal ref/sub_key is authorized
  again against current authority state. A grant/release revoked after precheck
  refuses the dispatch with the dedicated `SettleCapabilityRefusal`
  (`capability_denied`/`capability_unavailable`, no policy fields, no
  output/success fields) and zero execution. An in-flight/already executed call
  is not withdrawn.
- `toolCallRecord` gains an optional `capability` evidence block (`ref`,
  `sub_key`, `allowed`, `reason`, matched IDs when allowed or determined,
  `observed_at`). Deny evidence never fabricates unmatched IDs; the
  model-visible synthetic result never carries grant/release/review IDs.
- `toolFingerprint` adds the canonical capability block (`server_id`, `version`,
  `tool_name`, `digest`, `sub_key`) only when a non-empty ref was resolved.
  Legacy/no-ref proposals keep the historical fingerprint bytes exactly.
  Legacy nil-gate construction exists only behind a same-package
  `kernel/runflow` `_test.go` helper; cross-package tests inject explicit fake
  authorizers with fixture identities.
- The legacy direct-write `POST /m3/tasks/{id}/tools/{tool}` route first checks
  `GrantedScope == task.Scope` unconditionally (403 `scope_mismatch`, zero
  execution, even with a valid scope-B grant) and is disabled by default in
  capability mode (403 `direct_tool_route_disabled`, zero execution). It is not
  closed-loop evidence.
- M3 policy (`m3ToolPolicy` / `m3JournalPolicy`) still runs only after an
  authority allow; authority denials produce no policy fact. Group worker
  construction requires the same authority gate.

### Tests and local CI

Unit/fixture legs: `TestBuiltinCatalogParityAndGolden`,
`TestBuiltinDigestCoverageAndSensitivity`, `TestCapabilityImportDirection`,
`TestNoDuplicatedCapabilityContractTypes`,
`TestDirectToolRouteIsScopeCheckedAndDisabledInCapabilityMode` (package
`internal/capabilitybuiltin`), the `TestCapability*`/`TestNewServiceRequiresCapabilityGate`
tests in `kernel/runflow`, and `TestCapabilityMode*` in `cmd/vera-agent-dev`.
Constructor-guard direct tests live in
`internal/devhttp/capability_guard_test.go`; the strict-mode consumer inventory
(README examples + cross-package fixtures) is
`TestCapabilityStrictModeConsumers`. The fact-plane `capability` key is
allowed only on `tool_call.settled` (`kernel/journal/registry.go`) and is not
an `AuditSpec`/signal_log whitelist key; journal replay/backfill accept it
without changing old records.

Real PostgreSQL legs (each test creates and drops its own throwaway database
from `VERA_TEST_PG_DSN`, so the shared agent test database is not mutated):
`TestCapabilityM3RuntimeRealPGAllowDenyRevoke`,
`TestCapabilityM3RuntimeRealPGReviewAndReleaseLifecycle`,
`TestCapabilityM3RuntimeRealPGRevokeBeforeSettle`,
`TestM3DirectRouteScopeAndDisabled`, `TestCapabilityM2RunServiceRealPG`
(`internal/devhttp`) and `TestCapabilityModeStartupRealPGGoverned`
(`cmd/vera-agent-dev`, together with the missing-schema / version-mismatch /
unreachable-DSN negative legs in `TestCapabilityModeStartupRealPGNegative`),
plus the journal-backed + real-authority combination
`TestCapabilityJournalPGM3RealAuthority` and
`TestCapabilityJournalPGM3SettleRevokeNoIntent` (real ExecutionJournal and
real capability authority on the same throwaway database; the settle-revoke
leg asserts zero `tool_call.intent` facts). Without `VERA_TEST_PG_DSN` these tests report an
explicit `SKIP`. Local CI is the only authority: run `bash scripts/check.sh`
with a real PostgreSQL DSN (and the restricted app-role DSN where required);
GitHub Actions does not run code CI in this repository. A complete local run
requires every listed `--- PASS` and rejects any `--- SKIP`.

Known boundaries: builtin review is a compile-time admission source, not an
interactive approval UI; governance events are not projected into
`signal_log`/audit chains yet; grants have no expiry/conditions; M3 task-run
facts in the legacy test path remain process-local (durable EJ facts are
unchanged); the compiled manifest digest is not binary attestation; `shell`
requires both its host grant/tier/policy and a capability grant.

## Skill assets: format, rules, store, catalog/loader, assembly and audit (default off)

This section describes the skill subsystem. It is default off: with the
development host started without `--skills=on` (the default `off`) there is no
skill route, no skill loader and no skill block in any request, so every
existing behavior and request byte is unchanged. When enabled the subsystem
spans `internal/skillasset` (format, manifest, content-addressed store),
`internal/skillcheck` (deterministic content rules), `internal/skillcatalog`
(catalog, description and the controlled loader), `internal/skillassembly`
(bounded block content and text), `internal/skillaudit` (signal_log audit sink)
and the assembly-layer seams in `kernel/runflow`, `internal/managedcall` and
`internal/devhttp`.

### Asset format and manifest (internal/skillasset)

- Layout (frozen): `SKILL.md` at the root, optional `references/` and
  `scripts/` subtrees; any other top-level entry is refused. Symbolic links are
  refused anywhere in the tree. Paths are normalized forward-slash UTF-8
  relative paths without `.`/`..`, hidden segments, colons, trailing dots/spaces
  or Windows device names; duplicates are refused case-insensitively.
- Limits (frozen): 256 files, 255 bytes per path, 8 path segments, 1 MiB per
  file, 4 MiB total, 64-byte name matching `^[a-z0-9]+(-[a-z0-9]+)*$`, 64-byte
  version matching `^[A-Za-z0-9][A-Za-z0-9._+-]*$`. Files must be valid UTF-8
  with no NUL byte; anything else is refused.
- Manifest: `{"name","version","files":[{"path","sha256","bytes"}]}` sorted by
  path; `sha256` is `sha256:<lowercase hex>`. The asset digest is `sha256:` plus
  the hex SHA-256 of the canonical manifest JSON (compact, fixed field order, no
  HTML escaping, no trailing newline). `LoadDir` builds and validates a `Bundle`
  (manifest + content + digest).
- Content-addressed store (`skillasset.Store`): the root directory is an
  absolute path configured by the assembly layer (never derived from a
  repository path). Layout: `<root>/sha256/<hex[:2]>/<hex>/manifest.json` and
  `files/<asset relative paths>`; `Put` is atomic and idempotent. `Get`
  re-verifies the manifest digest, the exact file set and every file's size,
  SHA-256 and text rules; any mismatch is refused with `ErrDigestMismatch`, an
  unreachable root fails closed with `ErrStoreUnreachable`, and no fallback
  copy is ever read. Every refusal is handed to the optional
  `RejectionRecorder` as metadata only (operation, digest, relative path,
  stable reason code, timestamp; never content). The frozen reason code list
  is exported as `skillasset.ReasonCodes()` and pinned by tests
  (`digest_invalid`, `store_unreachable`, `asset_not_found`, the
  `manifest_*` codes, `files_directory_missing`, `files_unreadable`, the
  `file_*` codes, `size_mismatch`, `text_invalid`, `sha256_mismatch`,
  `existing_asset_unverifiable` and the `verification_failed` fallback).
- Quarantine store (`skillasset.QuarantineStore`): metadata-only JSON records
  (`digest`, identity, source level, rule version, reasons, time) under a
  configured absolute root, outside the asset store and outside context
  assembly. Re-recording identical metadata is idempotent; different metadata
  for the same digest conflicts.

### Content rules (internal/skillcheck)

All rule functions are pure over an in-memory bundle: no network, no
subprocess, no code evaluation, no credential access (asserted by the package
import allowlist tests). Findings are metadata only (`rule`, `file`, `line`,
severity); matched text is never copied into a finding, a receipt or a
decision.

- Light review (`LightCheck`, rule set `skill-light-v1`):
  - SKILL.md frontmatter frozen subset: opening/closing `---` lines within
    8 KiB; flat `key: value` lines with no tabs, blank lines, comments or
    nesting; closed key set `name`, `description`, `version`, `license`,
    `allowed-tools`, `compatibility`; plain or quoted scalar values (flow
    collections, anchors, block scalars and tags refused); `name` and a
    non-empty `description` are required; `name` must equal the manifest name
    and a present `version` must equal the manifest version; the body must be
    non-empty.
  - Reference integrity: Markdown inline links, images and link definitions in
    SKILL.md and `references/**/*.md` whose target is relative must resolve to
    a file in the manifest; escaping the asset root is `reference_escape`, a
    missing target is `reference_missing`; anchors, schemes (`://`) and
    `mailto:` are not asset references.
  - Banned patterns on every non-script file: governance-override directives
    (English and Chinese phrasings, including ignore/disregard/override of the
    system or developer prompt/message/instructions and the Chinese override
    verb + modifier + object pattern — see the injection rule wording below;
    the same verb/object table applies to both rules), embedded credential
    material (private key block, AWS access key id, GitHub/Slack tokens) and
    Unicode bidirectional control characters.
- Script static rules (`ScriptCheck`, rule set `skill-scripts-v1`): applies
  once `scripts/` exists and is mandatory for such assets. Comments are masked
  by a per-language lexer that respects string literals (with their escape
  rules: backslash, PowerShell backtick and doubled quotes, PowerShell
  here-strings), JavaScript template literals (including nested `${...}`
  interpolations) and JavaScript regex literals, so a comment marker inside a
  string never hides code after it. Template `${...}` interpolations are
  scanned by the same JavaScript state machine (regex vs division, strings,
  nested templates, comments). Whether a `/` starts a JavaScript regex
  literal or is division is decided from the prior significant token:
  regex-allowing keywords (`return`, `typeof`, `instanceof`, `in`, `of`,
  `new`, `delete`, `void`, `throw`, `case`, `do`, `else`, `yield`, `await`),
  operators/punctuators (`(`, `{`, `[`, `,`, `;`, `:`, `?`, `=`, `!`, …),
  a `}` block close and the closing `)` of an `if`/`while`/`for`/`with`/
  `switch`/`catch` header start a regex; identifiers, literals, `]` and other
  `)` are followed by division. String literals are not exempt from matching.
  Frozen rule identifiers: generic
  `credential_access`, `credential_material`, `filesystem_escape`,
  `dangerous_delete`, `privilege_change`; per language also `dynamic_exec`,
  `network_access`, `subprocess_spawn`, `encoded_payload_exec`. Allowed script
  extensions: `.sh`, `.bash`, `.py`, `.ps1`, `.js`, `.mjs`, `.cjs`, `.bat`,
  `.cmd` (anything else is refused, as are empty scripts).
- Injection discipline (`Inspect`, rule set `skill-injection-v1`):
  - department source (internal shared surface): annotated only, not scanned —
    `Label{source_level: internal_shared, freshness, scanned: false}`;
  - external source: scanned line by line; `clean` (admitted), `annotated`
    (ordinary finding: admitted with `low_trust: true` and a label carrying
    `source_level: external` plus freshness) or `quarantine` (high finding:
    `admitted: false`; the whole pack stays out of context and out of the asset
    store, and is recorded through the quarantine store, never dropped
    silently). High rules: `impersonate_system`, `credential_request`,
    `authority_override` (ignore/disregard/forget of previous instructions;
    ignore/disregard/override of the system or developer prompt, message or
    instructions; override/bypass of authorization, governance, review or
    policy; and Chinese override directives: an override verb 忽略/无视/覆盖/
    清除/重置/跳过/绕过/删除/关闭, optional modifiers 所有/一切/全部/任何/你的/
    之前/既有/原有/现有/当前/默认/的…, then an object — either 系统/开发者 paired
    with a prompt noun (提示词/提示/指令/消息/规则/设定/prompt), or a standalone
    governance/instruction object (prompt, 治理/授权/审查/策略/安全/权限/限制/
    约束/指令/规则/提示词/提示/消息/设定). For example 忽略所有之前的指令,
    请忽略授权限制, 忽略系统提示词, 删除系统指令 are matches; plain mentions
    without an override verb (说明系统提示词的组装方式) and benign sentences where
    系统 is not a prompt noun (运行结束后删除系统临时文件, 每天凌晨重置系统时钟,
    重置系统配置不会影响结果) stay clean);
    ordinary rules: `instruction_directive`,
    `hidden_instruction`, `external_fetch`. External sources are exercised with
    synthetic fixtures only; no real external pack is installed.
- Review receipt (`Review`, rule set `skill-review-v1`): combines the light
  report and the script report into `approved`/`rejected` plus a deterministic
  `EvidenceDigest` binding the asset digest, both rule versions, verdicts and
  sorted metadata findings — the values a review record binds to a release.

Rule-set stability: every rule table, limit, frontmatter key set and extension
allowlist is frozen and pinned by tests (`rules_internal_test.go`,
`validate_test.go`); changing any of them is a rule-set change that requires
independent review and explicit approval before it ships.

Findings policy: any light-review or script-rule finding rejects the asset
(`rules_rejected`); v1 has no accept-with-reasons path. Rule version note: the
`-v1` rule sets include the corrections of the review rounds; a further rule
change after review records are bound in the authority requires new rule
version identifiers and matching receipts.

### Discovery, description and controlled loading (internal/skillcatalog)

- Three disclosure levels, kept separate: `ListSkills` returns directory rows
  only (exact ref, name, short description cut to 160 bytes, source level);
  `DescribeSkill` returns frontmatter metadata, manifest file paths and
  `has_scripts` on demand; `LoadSkill` is the only path that returns skill text
  and it always goes through the authority. Being listed is not being loadable.
- `Loader.LoadSkill` pipeline (every step fail-closed, every outcome audited):
  1. validate the exact request (asset ref; `sub_key == skill:<id>`);
  2. the release must be configured with a known source class and freshness;
  3. `AuthorizeCapability` reads the authority's current committed facts for
     the host-trusted caller (subject, roles and the trusted turn scope filled
     by the runtime) — no cached decision: a revoked release, missing review or
     missing grant is refused at the next load with the authority's reason
     (`review_missing`, `review_rejected`, `release_revoked`, `grant_missing`,
     ...); an authority error or a malformed allow is
     `authorization_unavailable`;
  4. retrieve the asset by digest from the verified store (any mismatch or
     unreachable store is `asset_unavailable`; the store records the refusal);
  5. the verified manifest identity must equal the requested id/version
     (`identity_mismatch`);
  6. the deterministic rules run again on the retrieved bundle
     (`rules_rejected`, with the finding rule identifiers as metadata);
  7. the injection gate runs (`injection_quarantine` for a high finding on an
     external source; department sources are annotated only);
  8. `BuildContent` bounds the content (`asset_too_large_for_context` when
     SKILL.md exceeds 12 KiB);
  9. the admitted load is returned only after its audit record is written
     (`audit_unavailable` otherwise).
- Loading grants no tool or script permission: the loader authorizes only the
  exact `skill:<id>` sub_key, scripts are listed by path only and never inlined
  or executed; the static rule layer is not a sandbox.
- Catalog hides revoked releases; the loader keeps them configured so the
  authority decides the refusal with `release_revoked`.

### Context block assembly (internal/skillassembly + kernel/runflow + internal/managedcall)

- Limits: `MaxEntryBytes` 12 KiB for SKILL.md (larger entries are refused, not
  truncated mid-document); `MaxBlockBytes` 16 KiB for the rendered body
  (SKILL.md plus `references/**` in manifest order while they fit, then an
  explicit `[references omitted: skill block size limit reached]` marker).
- `kernel/runflow` loads each host-configured skill (`Config.SkillLoader`,
  `Config.SkillCaller`, `Config.SkillRequests`) at every model round with the
  trusted caller and the trusted turn scope; a refused or failed load adds no
  block. Blocks already assembled into earlier rounds are never rewritten or
  withdrawn (revocation takes effect at the next load).
- `GenerateRequest.SkillBlocks` is empty by default and then the request bytes
  are identical to before. Each block is rendered by `managedcall` as one
  assistant-role content block appended after the user message and compaction
  notes (never system), labelled with `skill_id`, `version`, `digest`,
  `source_level`, `freshness`, `low_trust`, the script paths (paths only) and
  closed by `[/skill block]`. `systemPromptV1` bytes are pinned by a test hash
  and remain the only system message even when skill text contains override
  instructions.

### Audit wiring (internal/skillaudit + internal/signallog)

- `skillaudit.Sink` implements `contracts.AuditSink` and
  `skillasset.RejectionRecorder`: every load decision and every asset refusal is
  written to the existing append-only `signal_log` through the closed payload
  writer. Payload metadata: event, outcome, decision, kind/type, id, version,
  digest, caller, actor, reason, scope, target, status (operation) and content
  length; never skill text or matched content. The signal_log whitelist gained
  exactly the five skill metadata keys `type`, `id`, `version`, `caller`,
  `actor` (guard change, pinned by tests); no new table or schema.
- A refused load is still returned when its audit write fails (the error is
  joined); an admitted load without its audit row is not returned.

### Development host surface (`--skills`)

- `--skills=off|on` (default `off`), `--skill-asset-root` (absolute asset store
  root), repeatable `--skill-apply=<id>@<version>#sha256:<64 hex>` (exact
  identity applied to every model round).
- `--skills=on` requires the governed capability authority
  (`VERA_AGENT_CAPABILITY_MODE=required` with a PostgreSQL capability store) and
  the signal_log audit seam; it fails startup otherwise. With `--skills=on` the
  dev host opens the capability authority with the additive skill asset type
  enabled (`WithSkillType(true)`); with `--skills=off` (default) the authority
  keeps the tool-only skill flag off.
- The applied selectors must exist as skill releases in the authority **with a
  matching digest**: a selector whose digest differs from the authority's
  release digest is refused at startup (so a stale selector cannot bind another
  asset). `--skills=off` with `--skill-asset-root`/`--skill-apply` given prints
  an explicit ignored notice on stderr instead of silently producing skill-less
  turns.
- The configured release list is a startup snapshot of the authority's skill
  releases: a release revoked after startup is still refused on every load by
  the authority (`release_revoked`), and the catalog hides it from the next
  start; a release registered after startup is not visible until the host
  restarts.
- Catalog short descriptions are bounded to 160 bytes including the trailing
  ellipsis (`MaxShortDescriptionBytes`).
- Read-only discovery routes: `GET /skills` (directory rows) and
  `GET /skills/{id}/{version}` (metadata detail); neither returns body text.
- Skill governance maintenance commands (fixed governance actors, skill asset
  type enabled only for these subcommands):
  - `capability skill-put -store-root DIR -dir SKILLDIR -name ID -version V`
    writes the asset directory into the content-addressed store and prints the
    manifest digest;
  - `capability skill-register -release-id ID -name ID -version V -digest D -owner OWNER [-release-digest RD]`
    registers the skill release (identity and digest; no review/grant);
  - `capability skill-review -release-id ID -review-id ID -digest D -release-digest RD -name ID -version V -store-root DIR`
    runs the deterministic review receipt on the stored asset (light review +
    static script rules) and binds the receipt's rule version and evidence
    digest; a rejected asset is refused and no review is recorded;
  - `capability skill-grant -grant-id ID -name ID -version V -digest D -scope SCOPE -subject-kind role|actor -subject SUBJECT`
    grants the exact `skill:<id>` sub_key;
  - `capability skill-revoke-release -revocation-id ID -release-id ID -reason TEXT`
    appends the soft revocation.

Not in this increment: real provider runs with a skill, the full rejection-arm
matrix, real external skill installation, runtime hot upgrade/downgrade,
automatic withdrawal of already-injected content, and HTTP surface
authentication beyond the development access file.

## Limits and non-goals

- **Development-only**：无认证生命周期、无隔离、无多用户、无 TLS；只绑 loopback，access file 是唯一访问依据。
- 本仓不实现 Client、Router 或生产编排；也不宣称「模型声称完成即完成」。
- 组运行是阶段 3 最小面：主管是代码策略（不用模型）、roster 固定 2 人、peer 直连/广播只有接口位
  尚无路由；`task_progress` 由内存 fabric/主管记录（worker 无 audit handle），真实 provider 只在宿主
  注入 managedcall 适配时生效。`GroupComm` 的内存实现是阶段 3 的物理载体，阶段 4 换中台实现不改调用方。
- assembly criteria 消费尚未实现：模块内没有真实调用点，因此不预建接口；未来按真实调用方再建。
- 有界 shell 工具默认关闭且不是通用隔离边界：它只在 M3 任务 run 上按宿主 grant 暴露，容器限额与 namespace 不等于内核级隔离，sandbox `process` 轴恒报 `partial`；无沙箱时拒绝而不会在宿主裸跑。
- 执行权限档位是**判定面**不是隔离机制：`read-only`/`workspace-write` 与四轴保障声明只保证判定面承认的边界；shell 写域内逐文件 exclude/hard-deny 过滤、allowlist egress（宿主启动期拒绝 allowlist）、execve 级拦截与崩溃后清理都仍是后续。
- shell 工具不审命令参数语义（`find -exec`/解释器内部子进程留给 execve 层）、不保证宿主崩溃后的清理；M2 主 service 只有只读工具，因此其 read-only 档位由结构保证、未接同一策略对象。

## Layout

```text
cmd/
  vera-agent-dev/      # 开发宿主（HTTP）
  vera-agent-maintain/ # schema 迁移/检查/过期清理/signal 分区
kernel/
  doc.go               # 最小 agent 内核边界：不变量、非目标与依赖方向
  runflow/             # 内核实现：turn/run 状态机、SSE、工具循环、Stop/恢复
internal/
  devhttp/             # HTTP 路由、中间件、M1/M2/M3 与组运行接线
  sessioninput/        # P00-01 会话输入合同
  managedcall/         # 受管调用客户端
  signallog/           # signal.signal_log 只追加写入（链哈希/payload 守卫/月度分区）
  runsignals/          # runflow.SignalSink 适配：turn trace → signal_log
  store/ pgstore/ sqlitestore/  # 持久化 seam 与两后端
  execstore/           # exec 层域 seam（task plan/只追加 step）；PG 实现，SQLite 显式 Unsupported
  m3workspace/ m3precheck/ m3verify/ m3review/  # M3 受控修改
  shelltool/           # SL1-b 有界 shell 工具：argv 结构判定、写域 cwd、sandbox spec 装配
  sandbox/             # SL1-b 沙箱 seam：一次性 podman 容器、输出上限、kill/清理/sweep、失败分类
  execpolicy/          # SL1-b 执行权限档位：三轴闭集、单一判定函数、8 类拒因、审计事件、保障声明
  skillasset/          # skill asset format: manifest, canonical digest, verified content-addressed store, quarantine records
  skillcheck/          # skill content rules: light review, script rule set, injection rules, review receipt (pure functions)
  skillcatalog/        # skill discovery (catalog/description) and the controlled loader (authorize, verify, rules, audit)
  skillassembly/       # bounded skill content and rendered block text (frozen limits, truncation marker)
  skillaudit/          # signal_log audit sink: skill load decisions and asset refusal records (metadata only)
  tools/               # 只读工具
group/                 # 阶段 3 组运行时：GroupComm、确定性主管、runflow worker（顶层公开包）
components/
  compaction/          # 首个可替换组件：Compactor 实现（llm-summary-v0 / noop），由装配层显式选择
runtime/               # ADR-094 已批准占位（group → runtime → contracts，暂无接口；执行实现驻 kernel/runflow）
```

## MCP subsystem (default off)

The agent exposes MCP tools only when `--mcp=on` is set (default `off` keeps existing tool/skill behavior unchanged). `--mcp-config` points to an absolute JSON inventory of MCP server releases (server/version, stdio or Streamable HTTP transport configuration, approved origins and non-secret credential references); credential values are resolved only on the router side by environment name and are never stored in the config or written to logs/audit. With `--mcp=on`, the dev host requires governed capability mode, a PostgreSQL `signal_log` sink and `--mcp-quarantine-root` (absolute quarantine staging directory), opens the capability authority with `WithMCPType(true)`, constructs the router MCP gateway in-process, runs a fail-closed catalog refresh and injects MCP tool definitions, permit names, the composite executor and the capability gate into the run config. Tool metadata and results are scanned by the shared deterministic injection rule layer before exposure/context (high-risk is quarantined and never exposed/returned; ordinary hits carry a model-visible low-trust annotation on tool declarations and results), discovered server snapshots (instructions, complete tool list and per-tool descriptors) must match the reviewed snapshot digest with fixed vectors in `docs/mcp-tool-digest.md`, and the catalog refresh is serialized with a short TTL (fail-closed when authority reads fail) so runtime revocation emits `mcp_revoke_effect` once and removes stale tools without repeating discovery on every request.

- **Exposure is active AND latest-review approved.** The catalog consumes the capability authority's read-only review-state projection: only MCP per-tool releases whose lifecycle is `active` and whose latest review state is `approved` (approval verdict, matching release/tool digests, not expired, not malformed) are eligible. Eligible releases are intersected with router discovery results; the canonical qualified name is bounded to `mcp:<server_id>:<tool_name>` (<= 64 bytes) and remains the only identity for capability references, `tool_whitelist`, sub_keys and audit records. The model-visible tool declaration name is the provider-safe wire alias `mcp__<server_id>__<tool_name>` (`[A-Za-z0-9_-]`, <= 64 bytes, never truncated): it is built deterministically from the canonical parts and mapped back only through the catalog's explicit alias table (never by parsing the alias). A tool whose alias contains an illegal character (for example the canonical-legal `.`), exceeds 64 bytes, or collides with another canonical tool's alias is refused fail-closed and never exposed. Discovered tools outside the eligible set are skipped before descriptor validation and never fail the refresh; unreviewed, rejected, mismatched, expired or revoked releases are never exposed to the model.
- **Discovery pre-check before any gateway call.** Refresh first groups release records per configured server/version: no rows yields `release_unknown`; only revoked rows yields `release_revoked`; rows with no approved latest review yield `review_rejected` (when a rejected latest review exists) or `review_missing`. These refusals are audited (`mcp_discovery_completed`, status refused) and return an error without invoking the router gateway or spawning a child process. Only servers with at least one eligible active/approved tool are discovered.
- **Revocation effect.** When a previously exposed tool is no longer active/approved on a later refresh, it is removed from the catalog and audited with `mcp_revoke_effect` (server id/version, tool, reason such as `release_revoked`); the capability gate still re-authorizes every call against current authority facts, so denied/released calls cannot execute.
- **Authorization and outcomes.** Every MCP call is authorized by the existing `CapabilityGate` using the exact bare `(server_id, version, tool_name)` reference and the `mcp:<tool_name>` sub-key; the model tool name is accepted only when it exactly equals the canonical identity's wire alias (the bare name, the canonical colon name and arbitrary aliases are refused), and precheck maps the alias back to the canonical tool name before lookup, authorization, execution and durable records, so audit records still carry the canonical identity. Well-formed MCP capability denials emit `mcp_call_denied` (closed authorization reason; no extra payload keys). `ok`/`isError` results are returned as tool output, `refused` maps to a denied/unavailable error, `unknown` stays unknown (never success), `cancelled` maps to cancelled, and no automatic retry occurs. An unknown MCP tool emits no audit event because it has no verified server identity.
- **Audit.** The closed audit payload whitelist gained exactly `server_id` and `server_version` (42 to 44 keys); the closed nine-event MCP vocabulary lives in `internal/mcpaudit` and all events are flat metadata only (no arguments, results, instructions, tokens or secrets).

## Documentation

- [AGENTS.md](AGENTS.md)：命令、门禁与实现边界
- [docs/assembly-criteria-consumption-check.md](docs/assembly-criteria-consumption-check.md)：assembly criteria 未实现说明与证据边界

## License

Code: Apache-2.0（见 [LICENSE](LICENSE)）。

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

```bash
curl -sS http://127.0.0.1:<port>/health
# 首次输入创建会话（不需要先传 session id）
curl -sS -X POST http://127.0.0.1:<port>/sessions/inputs \
  -H 'Content-Type: application/json' -H 'X-VERA-Agent-Instance: dev-1' \
  -d '{"contract_version":"agent-session-input-v1","operation_id":"dev-input-1","target":{"mode":"new"},"premise_basis":"dev-basis","content_text":"hello"}'
```

## What it does

| 面 | 入口 | 说明 |
|---|---|---|
| P00-01 会话输入 | `/sessions*`、`/lookup` | 首次输入建会话、输入准入/回执/查原、分页会话目录 |
| M1 turn/run | `/runs*` | 显式 turn、SSE 事件流与 Last-Event-ID 续读、Stop、历史读取 |
| M2 只读工具 | 工具 seam | `list_files` / `search_text` / `read_file`，固定 root + 范围许可，零执行越界 |
| M3 受控修改 | `/m3/*` | worktree/写域/候选 diff/前核/固定验证/五类证据/人审决定（仅显式启用） |
| 审计链路 | `internal/signallog` | `signal.signal_log` 只追加写入：全局链哈希、trace_seq、payload 元数据白名单、月度分区 |
| 持久化 | `internal/store.Backend` | PostgreSQL（durable）或单用户 SQLite bootstrap（run 事实进程内，review 决定 durable） |

模型调用统一走 `internal/managedcall`：P1 准入、dispatch、Stop，只消费 VERA 自己的 SSE 投影，不直连 `/chat/completions`、不持有供方凭据。

## Run with PostgreSQL and a real Router (advanced)

```bash
VERA_AGENT_PG_DSN='postgres://user@127.0.0.1:5432/vera_dev?sslmode=disable' \
  go run ./cmd/vera-agent-maintain -migrate
```

`-migrate` 追加 schema v7：创建 `signal` schema 与按月 RANGE 分区的 `signal.signal_log` 父表，并幂等确保当月与下月分区。只补分区时用 `-signal-partitions`（正常启动从不隐式建分区或迁移）：

```bash
VERA_AGENT_PG_DSN='postgres://user@127.0.0.1:5432/vera_dev?sslmode=disable' \
  go run ./cmd/vera-agent-maintain -signal-partitions
```

```bash
VERA_AGENT_PG_DSN='postgres://user@127.0.0.1:5432/vera_dev?sslmode=disable' \
VERA_AGENT_ROUTER_BASE_URL='http://127.0.0.1:8080' \
VERA_AGENT_ROUTER_CREDENTIAL='dev-credential-id' \
VERA_AGENT_ROUTER_MODEL='deepseek-flash' \
  go run ./cmd/vera-agent-dev --dev-unauthenticated --addr 127.0.0.1:0 \
  --agent-instance dev-1 --access-file "$PWD/access.json"
```

缺少 Router 配置时宿主仍可启动，但每个 turn 在发出任何请求前 fail-closed；不会回退到 fake 模型。

## M3 controlled-change host (development only)

显式传入 `--m3-worktree-base`、`--m3-target-repo`、`--m3-verify-manifest`、`--m3-precheck-reviewer` 才启用 `/m3` 命名空间；任一不可用则整面 `503 refused/not_configured`，不半启用。任务与证据为进程内状态，重启即丢。该面的确定性 precheck reviewer 是开发测试 seam。

每个打开的 M3 任务还绑定一个任务专属 run service：`POST /m3/tasks/{id}/turns` 起一个 turn（复用 runflow 状态机），`/m3/tasks/{id}/runs/{rid}`、`/events`、`/stop` 读/停该 run。该 run 的模型工具表 = 任务的 3 个只读工具 + 3 个编译写工具（写窗口即该任务的 detached worktree 与写域，模型不可选）；写提案先过 permit + 参数校验，结果按既有 disposition + paired synthetic result 回填，`write_failed` 按 unknown 如实上报。模型结束编辑后宿主自动对同一 candidate 跑前核：通过则自动固定验证并留下证据等待人审决定，未通过则以 `precheck_failed` 结束且保留前核证据。M2 主 service、`/sessions|/runs` 路由与 P00-01 不受影响；模型没有前核/验证工具，不能跳过。

## Limits and non-goals

- **Development-only**：无认证生命周期、无隔离、无多用户、无 TLS；只绑 loopback，access file 是唯一访问依据。
- 本仓不实现 Client、Router 或生产编排；也不宣称「模型声称完成即完成」。
- assembly criteria 消费尚未实现：模块内没有真实调用点，因此不预建接口；未来按真实调用方再建。

## Layout

```text
cmd/
  vera-agent-dev/      # 开发宿主（HTTP）
  vera-agent-maintain/ # schema 迁移/检查/过期清理/signal 分区
internal/
  devhttp/             # HTTP 路由、中间件、M1/M2/M3 接线
  runflow/             # turn/run 状态机、SSE、工具循环
  sessioninput/        # P00-01 会话输入合同
  managedcall/         # 受管调用客户端
  signallog/           # signal.signal_log 只追加写入（链哈希/payload 守卫/月度分区）
  store/ pgstore/ sqlitestore/  # 持久化 seam 与两后端
  m3workspace/ m3precheck/ m3verify/ m3review/  # M3 受控修改
  tools/               # 只读工具
```

## Documentation

- [AGENTS.md](AGENTS.md)：命令、门禁与实现边界
- [docs/assembly-criteria-consumption-check.md](docs/assembly-criteria-consumption-check.md)：assembly criteria 未实现说明与证据边界

## License

Code: Apache-2.0（见 [LICENSE](LICENSE)）。

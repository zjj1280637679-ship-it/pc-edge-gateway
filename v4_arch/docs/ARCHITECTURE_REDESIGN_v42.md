# EdgeLite v4.2 — Minimal Architecture Redesign Blueprint

> Status: Blueprint (Docs Only) · Scope: `D:\pc-edge-gateway\v4_arch\` · Anchor: `2026-12-20`  
> Cross-references: [FOUR_TUPLE_SPEC.md](FOUR_TUPLE_SPEC.md) · [STANDALONE_INGRESS_BLUEPRINT.md](STANDALONE_INGRESS_BLUEPRINT.md) · [SSH_BACKUP_CHANNEL_BLUEPRINT.md](SSH_BACKUP_CHANNEL_BLUEPRINT.md)  
> Constraint: Documentation only; zero `.py`/`.ps1` changes, zero plaintext secrets/tokens, zero live Workers subdomains, zero legacy runtime coupling, bright skins only, zero-secret packaging.

## 0. Redesign Scope & Non-Goals

本蓝图针对 [FOUR_TUPLE_SPEC.md §4](FOUR_TUPLE_SPEC.md) 记录的 2026-12-20 实机 dogfooding 故障，给出最小化、直击根因的 v4.2 重构方案。

**明确不做的事（Non-Goals）**：
- **不**做膨胀式重写，仅替换引发失真与串线的四个共享边界模块。
- **不**合并三条独立通道线（`cloudflared`、`ngrok`、`ssh_backup` 仍保持严格零互导）。
- **不**引入任何旧版 EdgeDock 程序依赖（删除 `D:\pc-edge-gateway\*.py` 后仍可独立运行）。
- **不**新增暗黑模式皮肤（保持仅明亮浅色皮肤）与零密钥分发红线。

## 1. Dedicated Per-Line Loopback Listeners（消除公网平面劫持与身份伪装）

三条通道线在 TLS 终结与信任边界上具有本质差异，严禁再共用单一回环监听器和单一默认策略。v4.2 中每条激活的通道线各自绑定一个独立的临时回环监听端口（`127.0.0.1:0`），并绑定专属的 **Line Trust & Auth Profile**：

| 通道线 | 信任模型（Trust Profile） | 路由白名单 | 鉴权与转发策略 | `/health` 返回的 `plane` |
| --- | --- | --- | --- | --- |
| `cloudflared` | `provider_tls_end_to_end` | `/health`, `/mcp`（及可选 OAuth） | 将上游 MCP `Authorization: Bearer` 原样透传至 `upstream_mcp_url` | `"cloudflared"` |
| `ngrok` | `provider_tls_end_to_end` | `/health`, `/mcp`（及可选 OAuth） | 将上游 MCP `Authorization: Bearer` 原样透传至 `upstream_mcp_url` | `"ngrok"` |
| `ssh_backup` | `third_party_tls_termination` | `/health`, `/mcp` | 强制校验独立短期 `ssh_token`（CSPRNG、仅存哈希、退出即吊销），向上游转发前剥离该头 | `"ssh_backup"` |

**硬性不变量**：
- 每条公网监听器的管理端路径（`/status`、`/api/*`、`/events`、`/retry/*`、`/` 等）一律无条件返回 `403`。
- 独立监听器由网关控制面按通道线元数据工厂挂载，三条通道线模块本身仍不相互 `import`。
- 任何一条线的认证失败或令牌缺失，绝不影响另外两条线。

## 2. Single-Owner HTTP Framing & Keep-Alive Module（单一属主 HTTP 帧与长连接模块）

将此前分散在各 handler 中的请求体读取、提前拒绝与连接复用逻辑收敛进一个共享辅助模块，由单一属主统一维护以下契约：

- **提前拒绝与无体 `POST` 的帧安全**：所有早期拒绝响应（`400`、`401`、`403`、`404`）及无业务体的 `POST` 控制接口，必须显式排空 `Content-Length`（受安全上限约束）或强制响应 `Connection: close`，杜绝残留请求体污染同一 HTTP/1.1 Keep-Alive 连接上的后续请求行。
- **统一请求体上限**：代理转发前统一校验 `Content-Length` 与实际读取字节数，超出 `4 MiB` 一律返回 `413` 并安全关闭或排空连接。
- **SSE 分块流式转发**：对 `text/event-stream` 上游响应按块即时 flush，禁止整包缓冲或截断。
- **可信代理 IP 提取**：仅当直连来源处于可信回环/代理集合内时才解析转发头，防止伪造来源 IP 绕过限流。

## 3. Active Readiness Prober（主动就绪探测器）

将通道状态机收敛为诚实的三态主干，取代“正则拿到 URL 即长期卡死 `unverified`”的被动等待：

```
stopped → starting_unverified → ready_verified
```

- **触发时机**：通道线捕获公网 URL 后立即进入 `starting_unverified` 并启动该线专属的后台探测任务。
- **判定标准**：向 `<public_url>/health` 发起真实 HTTP 请求，同时满足以下三项才晋升为 `ready_verified`：
  1. HTTP 状态码为 `200`。
  2. 响应 JSON 中的 `plane` 字段与当前通道线名严格一致（`"cloudflared"` / `"ngrok"` / `"ssh_backup"`）。
  3. 成功测得并记录 `latency_ms`。
- **超时与退避**：单次探测设置有限超时；连续失败按退避间隔重试，已处于 `ready_verified` 的线路在连续探测失败后如实回退至 `degraded` 或 `error`（附带原因码），确保指标既不假绿灯也不假红灯。

## 4. Clean Control-Plane & Static Asset Separation（控制面与静态资源解耦）

- **静态 JS 拆离**：将控制台面板 JavaScript 从 Python f-string 中完全抽出为独立静态文件 `dashboard.js`，根除转义字符语法故障并支持直接执行 `node --check`。
- **统一 `status_payload()` 数据契约**：移除顶层冗余的 `ssh_backup` 镜像字段，收敛为单一权威 `lines` 映射 + 显式顶层 `loopback_only`：
  - 每条线路结构：`{ "running": bool, "ready_verified": bool, "latency_ms": number | null, "public_url": string | null, "error": null | "<code>" }`
  - 顶层显式字段：`"loopback_only": bool`（无任何公网线路处于运行/就绪态时为 `true`）。
- **即时上游探活接口与 UI 展示**：
  - 新增 `POST /api/config/upstream/probe`，在用户保存 `upstream_mcp_url` 时即时返回可达性、状态码与耗时反馈。
  - 前端面板如实渲染每条线的 `ready_verified` 状态与 `latency_ms`，清晰区分 `starting_unverified` 与 `ready_verified`。

## 5. Keep What Already Works（保留已验证资产）

以下经 2026-12-20 审计验证通过的机制原样保留，不在 v4.2 重构中改动：
- 三条严格独立的通道线模块（零互导，4 项单线卸载存活矩阵全部通过）。
- 单一真源 `v4_arch/run_gateway.py` 与 `v4_arch/VERSION`。
- 支持 `[switch]$SkipRegistry` 的便携式 `install.ps1` / `uninstall.ps1`。
- `app/dist_manifest.json` 分发清单校验机制。
- 仅明亮浅色皮肤（零暗黑模式）。
- 分发包 `FORBIDDEN_COUNT=0` 零密钥红线。

## 6. Mandatory v4.2 Ready-Gate（强制就绪门禁）

v4.2 代码实现完成并宣告就绪前，必须全部通过以下自动化断言：

1. **持久化 Keep-Alive 端到端测试**：在同一条复用的 HTTP/1.1 连接上顺序发送：
   - 第 1 个请求：`POST /mcp` 携带错误鉴权 → 必须返回 `401`。
   - 第 2 个请求：同一连接紧跟 `POST /mcp` 携带有效上游鉴权 → 必须返回 `200` 并成功完成 MCP `initialize`（证明零请求体错位且真实进入本机 PC 上游）。
2. **平面身份诚实性测试**：每条已启动公网监听器的 `GET /health` 返回自身准确的 `plane` 名称；`cloudflared` / `ngrok` 不得被 `ssh_token` 门禁劫持；所有公网监听器访问管理端接口一律 `403`。
3. **JS 静态语法校验**：对抽离后的 `dashboard.js`（及任何残留内联 `<script>`）执行 `node --check`，退出码必须为 `0`。
4. **AST 隔离守卫**：三线模块之间零互导，且零导入旧版 EdgeDock 模块。
5. **零密钥与脱敏卫生**：`FORBIDDEN_COUNT=0`；配置校验与诊断工具按值/模式（value/schema）脱敏，严禁仅按 `token`/`secret` 等固定键名扫描并裸读实机凭据文件。

## 7. Concrete Minimal Implementation Order（4 个最小实施块）

| 块编号 | 实施内容 | 停机校验门禁（Stop / Verify Gate） |
| --- | --- | --- |
| **Block 1** | 抽离单一属主 HTTP 帧与 Keep-Alive 辅助模块，覆盖早期拒绝（`400`/`401`/`403`/`404`）、无体 `POST`、`413` 上限、SSE 流式转发与可信代理 IP 提取。 | 复用单条 HTTP/1.1 连接回归测试通过（`401` 后 `200`；`POST /api/lines/*/stop` 后 `GET /health` `200`，零 `400`/`501` 错位）。 |
| **Block 2** | 为 `cloudflared`、`ngrok`、`ssh_backup` 各自绑定 `127.0.0.1:0` 独立回环监听器及专属 Line Trust & Auth Profile。 | `/health` 诚实返回对应 `plane`；`cloudflared`/`ngrok` 透传上游 `Bearer`；`ssh_backup` 强制隔离 `ssh_token` 并剥离转发；管理端全量 `403`。 |
| **Block 3** | 接入后台主动就绪探测器（`stopped` → `starting_unverified` → `ready_verified`）并统一 `status_payload()`（权威 `lines` 映射 + 顶层 `loopback_only`）。 | Mock 与实测确认 `200` + `plane` 匹配 + `latency_ms` 后立即晋升 `ready_verified`，连续失败如实回退，无假绿灯/假红灯。 |
| **Block 4** | 将面板 JS 抽离为静态 `dashboard.js`，新增 `POST /api/config/upstream/probe`，前端渲染 `ready_verified` 与探测耗时。 | 完整通过第 6 节 Ready-Gate（Keep-Alive `401→200`、`node --check`、AST 隔离、`FORBIDDEN_COUNT=0`）。 |

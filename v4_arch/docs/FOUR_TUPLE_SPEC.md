# EdgeLite v4.1 — Hardened Four-Tuple Specification (`1 + 1 = 2`)

> Status: Active Spec (Docs Only) · Scope: `D:\pc-edge-gateway\v4_arch\` · Audit Anchor: `2026-12-20`  
> Cross-references: [STANDALONE_INGRESS_BLUEPRINT.md](STANDALONE_INGRESS_BLUEPRINT.md) · [SSH_BACKUP_CHANNEL_BLUEPRINT.md](SSH_BACKUP_CHANNEL_BLUEPRINT.md)  
> Constraint: Documentation only; zero `.py`/`.ps1` changes, zero plaintext secrets/tokens, zero legacy runtime coupling.

---

## 1. 解耦边界：禁止耦合旧程序 vs 允许复用底层依赖

旧文档中部分压缩表述容易把“不耦合旧程序”误读为“不能使用任何已有本机工具或接入本机 MCP 上游”。此处显式拆分两条边界：

### 1.1 禁止耦合旧程序（Architecture / Code / Runtime Decoupling）

EdgeLite v4.1 在代码、进程、端口与凭据上与旧版 EdgeDock 严格隔离；删除 `D:\pc-edge-gateway\*.py` 后仍可独立启动并运行：

- **零代码导入**：不 `import` 或调用 `tunnel_coordinator.py`、`gateway_daemon.py`、`plane_manager.py`、`console_server.py`。
- **零进程依赖**：不依赖旧进程存活，不读取旧进程状态文件或共享可变全局状态。
- **零端口侵占与硬编码**：不占用旧 `:18081` / `:4040`；不写死 `:18080`。
- **零凭据混用**：不混用旧 `data\secret.txt` 与公网入口的短期隔离令牌（`ssh_token`）。

### 1.2 允许复用底层依赖（Shared Binaries / Infrastructure / Upstream）

以下属通用底座或动态配置目标，**允许复用，不构成旧程序耦合**：

- **本机已装二进制工具**：`cloudflared`（`2026.12.0`）、`ngrok`（`3.39.13`）、Windows OpenSSH `ssh.exe`（`9.5p2`）。
- **已有外部账号 / 基础设施能力（按需选用）**：Cloudflare 账号 / Named Tunnel / Workers 固定域名发现能力、`ngrok` 账号凭据（严格不写入源码、argv 或日志）。
- **动态 MCP 业务上游**：通过配置项 `upstream_mcp_url` 接入的本机或局域网 MCP 业务服务（例如 `gemini-web-pc-bridge`），属运行期动态上游目标，而非代码耦合。

---

## 2. 四元组规约（`1 + 1 = 2`：效果 / 条件与载体 / 策略 / 指标）

### 2.1 效果（`2` / Expected Effect）

四个可证伪的用户可感知结果：

1. **(a) 完整公网 MCP 闭环**：外部 MCP 客户端通过公网 HTTPS 入口 + 默认拒绝路由白名单 + 有效令牌，能够获得完整上游响应（含 SSE 流式输出）。
2. **(b) 诚实的控制面 UI**：状态面板可正常解析与交互；“OK”仅代表端到端实测通过，任何失败必须展示明确的原因码（`reason` / `last_error_code`）。
3. **(c) 三线严格隔离**：`cloudflared`、`ngrok`、`ssh_backup` 任意删除其中两条，剩余一条仍能独立启动与工作；三条全部删除后，控制面仍能诚实以仅回环管理模式启动并回报 `DEGRADED`（`no_public_ingress`）。
4. **(d) 边界锁定与凭据卫生**：经公网代理访问管理端接口一律返回 `403`；安装包零密钥；SSH 备用通道强制钉死 `known_hosts` 并使用独立短期 `ssh_token`。

### 2.2 条件与实现载体（`1,1` / Conditions & Carriers）

#### 客观约束条件
- 无家庭公网 IP、无自有域名、无本地权威 CA。
- Gemini Custom Connector 要求公网可达的 HTTPS 入口。
- 必须与旧版 EdgeDock 程序严格解耦（见第 1.1 节）。
- 安装包与分发产物严格零密钥。
- 免费 SSH 隧道节点（如 `localhost.run`、`a.pinggy.io`）会在服务端终结 TLS，存在明文流量可见性前提，因此禁止透传高敏管理凭据，仅允许受白名单与短期令牌保护的公网路由。

#### 具体实现载体清单
- **控制面**：回环管理面 `127.0.0.1:18090`（仅明亮浅色皮肤，零暗黑模式），含 `/status`、`/api/intro`、`/api/skill`、`/api/lines/*`、`/api/ssh_backup/*`。
- **可插拔上游**：配置项 `upstream_mcp_url`（允许回环与局域网私网地址，禁止写死单一旧端口）。
- **三条对等独立通道线**：`cloudflared`、`ngrok`、`ssh_backup`（平行对等，不互导代码，经 `PeerChannelRegistry` 汇总状态）。
- **可复用底层依赖**：见第 1.2 节（`cloudflared` `2026.12.0`、`ngrok` `3.39.13`、Windows OpenSSH `ssh.exe` `9.5p2`、按需外部账号能力、动态 `upstream_mcp_url`）。

#### 已排除 / 未安装候选
- **浏览器扩展中继**：≠ 无头反向代理，无法替代独立后台入站隧道，已排除。
- **未安装候选工具**（当前环境未安装，不纳入现行依赖）：`tailscale`、`devtunnel`、`frpc`、`bore`、`caddy`、`nginx`、`chisel`、`rathole`、`zerotier-cli`。

### 2.3 策略（`+` / Policy）

针对已知依赖故障与边界失真的闭环策略：

| 依赖故障 / 风险 | 闭环策略 |
| :--- | :--- |
| 通道间耦合导致单线故障拖垮全局 | 三线严格零互导（AST 守卫），任意状态汇总仅经 `PeerChannelRegistry` 快照完成。 |
| 免费 SSH 节点劫持或伪造 | 强制 `ALLOWED_SSH_PROVIDERS` 白名单与 `StrictHostKeyChecking=yes` 钉死 `known_hosts`。 |
| 主密钥泄露或公网复用 | 公网入口仅接受独立短期 `ssh_token`（CSPRNG、哈希存储、退出即吊销），拒绝 `data\secret.txt`。 |
| 子进程静默退出或反复崩溃刷屏 | `_watch_output` 显式捕获并上报退出码，配合崩溃循环退避（crash-loop backoff）。 |
| 无效配置在校验前污染运行态 | 采用原子暂存校验（atomic staged config validation），全部通过后才提交生效。 |
| `upstream_mcp_url` 畸形或注入风险 | 使用 `urlsplit` 做结构校验（合法 scheme/host/port、无空白与控制字符），**保持允许回环与 LAN 私网地址**。 |
| 公网代理超长请求、凭据透传或 SSE 截断 | 强制代理请求体上限（body cap）、剥离/不向上游透传 `ssh_token`、支持 SSE 流式转发。 |
| `ngrok` 探测端口死代码与参数失配 | 移除死 `web_port` / `probe_local_api()` 与 `--inspect=false` 的失配假设，统一实际运行与探测契约。 |
| 安装脚本与线上入口漂移 | 单一真源（single-source）维护 `run_gateway.py` 模板，杜绝 `install.ps1` 与线上运行脚本内容分叉。 |

### 2.4 指标（`=` / Metric）

#### 自动化就绪门禁断言（Automated Ready-Gate Assertions）
- 对所有渲染出的 `<script>` 块执行 `node --check` 语法校验，必须零错误。
- 端到端 Mock 测试覆盖完整链路：`public -> allowlist -> token -> upstream SSE`，验证完整流式响应与未授权拦截。
- `install.ps1` 内嵌模板与线上 `run_gateway.py` 的哈希一致（SHA-256 匹配）。
- AST 隔离守卫通过：三线模块之间零互导，且零导入旧版 EdgeDock 模块。
- `PeerChannelRegistry` 由真实探活结果更新，严格区分 `running`（进程存活）与 `ready_verified`（端到端验证通过）。

#### 禁用假绿灯代理指标黑名单（False-Green Proxy Metrics Blacklist）
- `active_channels: 0` 时仅凭 `/health` 返回 `ok` 即宣称公网可用。
- 仅凭 `/status?format=html` 返回 HTTP `200` 即宣称控制台 UI 正常。
- 仅凭 stdout 正则 `urls_discovered` 命中即宣称隧道已端到端可达。
- 依赖已失效或关闭检查端口的 `last_web_port` 死端口值。
- Python 单元测试全绿，但渲染出的 UI `<script>` 实际无法通过 JS 语法解析。

---

## 3. 2026-12-20 独立审计与闭环台账（Closed / Verified vs Open P2）

文档状态如实反映 2026-12-20 独立审计与修复复核结论，严禁将未修复项宣称为已完成。

### 3.1 Closed / Verified（`2026-12-20` 已闭环并独立复核通过）

| 级别 | 已闭环项与独立验证结果 |
| :--- | :--- |
| **P0** | `gateway_v4.py:3183` JS `'\n'` `SyntaxError` 已修复（两个渲染 `<script>` 块均通过 `node --check`，退出码 `0`）。 |
| **P1** | `run_gateway.py` 已提取为单一真源文件 `v4_arch/run_gateway.py`（消除嵌入式 PS1 here-string 漂移）。 |
| **P1** | 单一真源 `v4_arch/VERSION`（`4.1.0`）+ `_load_distribution_summary()` 读取 `app/dist_manifest.json`（`manifest_present: true`, `file_count: 28`）。 |
| **P1** | `install.ps1` 与 `uninstall.ps1` 已增加 `[switch]$SkipRegistry`（验证隔离安装/卸载不触碰在线 `HKCU`）。 |
| **P1** | `PeerChannelRegistry` 已通过 `sync_channels_from_lines()` 接线，严格区分 `running`（`DEGRADED`）与 `ready_verified`（`OK`）。 |
| **P1** | `_proxy_to_upstream()` 已加固（4 MiB `413` 请求体上限、SSE 分块流式转发、向上游剥离短期 `ssh_token` 的 `Authorization`、限流 IP 可信代理校验）。 |
| **P1** | `_watch_output()` 已在三条通道线上捕获子进程退出码，且 `cloudflared` 已补齐 `_failures` 崩溃退避。 |
| **P1** | 已实现 `validate_upstream_mcp_url()`（允许回环与 LAN 私网，拒绝云元数据/userinfo/控制字符等）、`_validate_host_key_line()`，以及 `custom_vps` 原子暂存配置校验 + 端口 `ValueError` + `identity_file` 校验（不锁死单一目录）。 |
| **P2** | 已移除 `ngrok_line.py` 死代码 `probe_local_api()` 与伪 `last_web_port`。 |

此外，以下基线项同样已验证通过（PASS）：
- 零旧版 EdgeDock 代码/运行时耦合。
- `66/66` 经公网代理访问管理端路径的测试全部返回 `403`。
- 桌面 `EdgeLite_v4_Setup.exe` SHA-256 校验一致，且 6 个禁用敏感文件均不存在。
- 单线卸载存活矩阵（Single-Line Ablation Matrix）4 项用例全部通过。
- 多语言 `zh-CN` / `en` / `ja` 共 `111` 个唯一 i18n 键保持完整对齐。
- 控制面仅提供明亮浅色皮肤，零暗黑模式。

### 3.2 Open Backlog（剩余 P2 待办，诚实保留）

| 级别 | 待办摘要 |
| :--- | :--- |
| **P2** | `NgrokTelemetry.set_meta()` 仍保留未使用的可选参数 `last_web_port`。 |
| **P2** | `status_payload()` 存在顶层重复的 `ssh_backup` 字段（待收敛至统一 `lines` 映射 + 显式顶层 `loopback_only`）。 |
| **P2** | 缺少 `.github/workflows/ci.yml` 自动化就绪门禁工作流。 |
| **P2** | 缺少 `SECURITY.md`、`CONTRIBUTING.md`、`v4_arch/config.example.json`，以及根 `README.md` 中区分旧版 EdgeDock（`v1.2.0`）与独立版 EdgeLite（`v4.1.0`）的说明节。 |
| **P2** | `test_v4.py` 待从 `mkdtemp` 对齐为 `TemporaryDirectory()` 自动清理。 |

### 3.3 明确驳回的越界挑刺（Rejected Out-of-Invariant Nitpicks）

- **不**封禁 `upstream_mcp_url` 的回环（loopback）或局域网私网 IP（本机/LAN MCP 业务上游属核心合法场景）。
- **不**为本地构建安装包强求 EV 代码签名。
- **不**将 `custom_vps` 的 `identity_file` 锁死在单一硬编码目录。

# EdgeDock (`v1.2.0`)

[English](./README.md) | **简体中文**

[![Version](https://img.shields.io/badge/version-1.2.0-d65a1e)](#)
[![Platform](https://img.shields.io/badge/platform-Windows%2010%2F11-0078d4)](#)
[![Python](https://img.shields.io/badge/python-3.10%2B-3776ab)](#)
[![License: MIT](https://img.shields.io/badge/license-MIT-2ea44f)](./LICENSE)

**EdgeDock** 是一款独立、零业务逻辑、纯数据驱动的 **Windows 本地反向代理、多通道公网穿透协调器与可插拔子模块管理台**，内置温润书信风桌面端（原生 Win32 系统托盘 + Edge/Chrome 无边框 App-Mode 窗口）。

它作为整台 Windows 主机的统一边缘入口，将公网流量转发、多通道隧道看护、仅本机控制界面、可插拔业务模块与轻薄托盘外壳彻底解耦为 **五平面并行架构**，实现严格的故障域隔离。

---

## 架构设计：五平面并行解耦与故障域隔离

所有核心平面均以独立的隐藏 Windows 进程组（`CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP`）拉起，彻底消除“父进程崩溃连带杀子进程”的级联故障。任意单一平面崩溃、升级或重启（乃至退出桌面托盘），均**不会**中断对等平面的运行。

```mermaid
flowchart TB
    Internet["公网客户端 / MCP 客户端"]

    subgraph P2["平面 2：隧道与发现协调器 (tunnel_coordinator.py)"]
        Ngrok["主隧道 (ngrok / cloudflared)"]
        CF["辅助隧道 (如 cloudflared quick + Worker KV 心跳)"]
        Mail["零密钥 HMAC 路由变更邮件播报 (route_notifier.py)"]
        CF -. "公网验活变更" .-> Mail
        Ngrok -. "公网验活变更" .-> Mail
    end

    subgraph P1["平面 1：纯网关数据内核 (gateway_server.py · 127.0.0.1:18080)"]
        GW["HTTP / SSE 反向代理 · mtime_ns 热重载 · deny_paths · RFC 9728/8414"]
    end

    subgraph P4["平面 4：可插拔业务模块 (modules.json)"]
        M1["本地计算单元 A (如 127.0.0.1:9001)"]
        M2["本地计算单元 B (如 127.0.0.1:9002)"]
    end

    subgraph P3["平面 3：物理隔离控制台 (console_server.py · 127.0.0.1:18081)"]
        UI["仅回环书信风控制台 (/_console 与 /_api/*)"]
    end

    subgraph P5["平面 5：轻薄桌面托盘外壳 (edgedock_app.py)"]
        Tray["Win32 Shell_NotifyIconW 托盘 + Edge/Chrome --app 窗口"]
    end

    Internet -- "HTTPS" --> Ngrok
    Internet -- "HTTPS" --> CF
    Ngrok --> GW
    CF --> GW
    GW -- "/unit-a/*" --> M1
    GW -- "/* (兜底路由)" --> M2

    Tray -- "唤起回环界面" --> UI
    UI -. "本地探活与生命周期控制" .-> GW
    UI -. "信号文件 / state/tunnels.json" .-> P2
    UI -. "本地 HTTP / 进程启停" .-> P4
```

| 平面 | 进程入口 | 默认监听地址 | 故障域隔离保障 |
| :--- | :--- | :--- | :--- |
| **1. 网关数据内核** | `gateway_server.py` | `127.0.0.1:18080` | 零 UI / 零模块导入；`routes.json` 零停机热重载，专注公网反代与流式转发。 |
| **2. 隧道协调器** | `tunnel_coordinator.py` | *(无监听端口)* | 独立看护主隧道、辅助隧道与 Worker KV 心跳；绝不干涉 `:18080` 或 `:18081`。 |
| **3. 隔离控制台** | `console_server.py` | `127.0.0.1:18081` | 硬绑定本机回环（永不经隧道暴露）；即使 `:18080` 或公网隧道宕机仍可 100% 排障恢复。 |
| **4. 可插拔业务模块** | `modules.json` 声明 | 各模块自定端口 | 由 `module_manager.py` 纯数据驱动，零跨仓硬编码导入。 |
| **5. 轻薄托盘外壳** | `edgedock_app.py` | *(Win32 托盘)* | 单实例互斥锁 + 书信风多分辨率图标；“仅退出托盘”不会停止任何后台平面。 |

---

## 核心特性

### 1. `routes.json` 零停机热重载
- `gateway_server.py` 内置无锁 `_HotConfigHolder`，按 `mtime_ns` 每秒检测 `routes.json` 变更。
- 新增路由、调整 `deny_paths` 或更新 `public_url` 均可毫秒级平滑生效，无需重启 `:18080`。
- 若配置文件正处于写入中途或临时存在语法错误，内核自动保留上一份已知可用配置，确保流量不断链。

### 2. 四层公网入口、一键免费穿透向导与 429 智能冷却窗
- **四层自动降级体系（彼此独立不互斥）**：
  - **第 1 层 · 公网IP/SSH备用入口向导**：若本机具备公网 IPv6 / 路由器 UPnP + 动态域名（**DuckDNS**、**Dynv6**）则可直接入站；否则仅本机回环管理可用，需配合白名单 SSH 备用中继或自有 VPS/隧道。内置一键向导（`POST /_api/ingress/direct/oneclick`）可自动完成 `0.0.0.0` 全网卡监听、Windows 防火墙入站规则检测与放行（权限不足时给出可一键复制的管理员命令 `admin_cmd`）、DDNS 更新与 CGNAT 检测，遇 CGNAT 时可自动启用免账号 Cloudflare 免费隧道兜底。
  - **第 2 层 · ngrok 固定域名**：支持免费 `*.ngrok-free.dev` 固定域名，控制台提供一键安装与热重启通道。
  - **第 3 层 · Cloudflare 永久 Worker 与兜底隧道**：支持 `cloudflared` quick/named 及 `routes.json` 中的 `extra_tunnels`。在向 Worker KV 注册（`PUT /_register`）前，强制通过公网 DoH（`dns.google`）解析 **且** 公网实测 `GET /_gateway/health == 200`（消除 Error 1016 僵尸隧道）；优雅退出时自动发送 `DELETE /_register` 注销。
  - **第 4 层 · 自定义域名（3 种模式 + 可选前置门禁鉴权头）**：清晰区分并托管三种接入方式：
    1. **外部已反代（`external_proxy`）**：登记已在外部 Nginx / Caddy / Tailscale Funnel / 花生壳指向本机 `:18080` 的自有公网地址；
    2. **Cloudflare Named Tunnel 托管（`cf_named`）**：填写自有域名与 Tunnel Token，EdgeDock 通过子进程环境变量 `TUNNEL_TOKEN` 安全托管 `cloudflared`（绝不暴露在命令行参数）；
    3. **FRP 客户端托管（`frp`）**：填写自建 VPS 的 `frps` 参数，自动生成隔离的 `.runtime_frp/frpc_*.toml` 托管 `frpc` 转发至本机 `127.0.0.1:18080`，禁用/删除时自动终止并清理。
    - 支持可选 **前置门禁鉴权头**（`Cloudflare Access` 服务令牌或自定义安全头），在测速时自动携带并严守 GET 响应与日志零明文密钥泄露。
- **429 智能冷却窗**：自动识别 `cloudflared` 临时隧道限流日志（`provisioning failed`、`status 429`、`too many requests`），进入可配置的 `rate_limit_cooldown_s`（默认 `600` 秒）冷却窗口避免死循环重试；同时支持在控制台、托盘或写入 `.restart_tunnel_<id>` 立即手动换新。
- **热读 Token 哈希**：每次注册与心跳（`heartbeat_ttl_s`，默认 `180` 秒）均热读最新 `routes.json` 中的 `token_hashes`，增删下游 Agent 无需重启隧道。

### 3. 零密钥 HMAC-SHA256 防伪路由变更邮件播报
- `route_notifier.py` 在已验活的公网 HTTPS 入口发生变更时，通过 SMTP 自动播报（内置 `gmail`、`qq`、`163`、`outlook`、`custom` 预设）。
- **绝对零密钥外泄**：邮件标题与正文绝不包含任何明文 Bearer Token 或密钥（发送前执行硬性 `SAFETY_ABORT` 安全拦截）。
- **密码学防伪验签**：对规范消息 `v1|<utc_ts>|<comma_joined_urls>` 使用每个活跃模块密钥计算截断 16 位十六进制 HMAC-SHA256，并以 8 位密钥指纹（`sha256(key)[:8]`）索引。远端 Agent 仅需使用本地既有密钥即可离线验签，彻底阻断伪造邮件诱导的 SSRF 或劫持攻击。
- **防抖与故障舱壁**：仅在实际入口变化时发送，遵守 `min_interval_s`（默认 `60` 秒）防抖间隔；SMTP 异常仅记录状态，绝不阻塞或拖垮隧道进程。

### 4. 严格回环 + Host + Sec-Fetch-Site + CSRF 四重防火墙
隔离控制台（`127.0.0.1:18081`）对 `/_console` 与 `/_api/*` 实施四重防线：
1. **严格纯回环 TCP 校验**：仅放行 `127.0.0.1` / `::1` / `localhost` 直连，凡携带 `X-Forwarded-For`、`X-Forwarded-Host`、`Forwarded`、`CF-Connecting-IP`、`CF-Ray`、`True-Client-IP` 等反代头的请求一律拒绝。
2. **回环 `Host` 头白名单**：阻断 DNS Rebinding 攻击，强制 `Host` 必须为本机回环主机名。
3. **浏览器 Fetch Metadata（`Sec-Fetch-Site`）拦截**：拒绝跨站请求（仅放行 `none`、`same-origin`、`same-site` 或本地非浏览器客户端）。
4. **写操作 CSRF 校验**：所有 `POST` / `PATCH` / `DELETE` 控制接口强制要求 `X-EdgeDock-Local: 1` 请求头，并校验存在的 `Origin` 必须属于回环地址；所有控制响应附加 `Cache-Control: no-store`。

此外，数据平面（`:18080`）对 `/_console/*` 与 `/_api/*` 设有硬隔离边界，绝不会穿透到 `/` 兜底上游（公网访问恒返 `404`；仅本机直连 `GET /_console` 返回 `307` 跳转至 `127.0.0.1:18081/_console`）。

### 5. `deny_paths` 抗编码绕过、OAuth 自动发现与 SSE 并发卫生
- **抗编码绕过路径归一化**：`gateway_server.py` 对 FastAPI 解码路径与 ASGI 原始 `scope["raw_path"]` **双轨**执行最多两轮 URL 解码、反斜杠转斜杠、`posixpath.normpath` 及大小写不敏感边界匹配，彻底封堵 `%2f`、`%2F`、`%252f`、`%2e%2e`、`//` 与大小写混写绕过。
- **防头投毒**：配置 `public_url` 后强制覆写透传给上游的 `X-Forwarded-Proto` 与 `X-Forwarded-Host`。
- **RFC 9728 / RFC 8414 §3 / OpenID 发现转发**：对启用 `strip_prefix: true` 的路由自动改写 `/.well-known/oauth-protected-resource/<prefix><oauth_mcp_path>`、`/.well-known/oauth-authorization-server/<prefix>` 与 `/.well-known/openid-configuration/<prefix>`，并注入 `X-Forwarded-Prefix`。
- **零缓冲流式传输与 SSE 并发计数卫生**：强制 `max_sse_clients` 并发上限（超限返回 `429`），自动附加 `Cache-Control: no-cache, no-transform`、`X-Accel-Buffering: no`、`Content-Encoding: identity`，仅在确认上游返回 `200 text/event-stream` 时增减活跃计数。
- **公网零路由枚举泄露**：公网/反代访问 `GET /_gateway/health` 仅返回 `{ok, status, service, version}`，不暴露任何内部路由或 `127.0.0.1` 端口。

### 6. Host-App Protocol v1：按连接动态显现独立程序与协议参数复用
- **未连接不显示入口**：外部独立桌面程序（如 **Edge Task Hub**）在未完成 **Host-App Protocol v1** 正式握手前，顶部导航栏**完全隐藏**其入口（仅在抬头右上角提供中性按钮 `+ 连接独立程序` → `POST /_api/host/protocol/v1/connect`），严守零硬编码入口与零跨目录读盘。
- **零密码协议参数复用**：完成真实在线实探与握手（签发仅存哈希的 `edk_*` 令牌）后，已连接程序可按用户开关经协议实时复用 EdgeDock 的公网入口地址（`GET /_api/host/protocol/v1/context`）与本机邮件中继（`POST /_api/host/protocol/v1/mail/send`），全程绝不暴露 SMTP 密码或混入电脑控制员工。
- **无缝同源嵌入与即时解绑**：已连接程序动态显现于顶部导航栏，通过 `/_embed/task-hub/admin?embed=1` 无缝嵌入并支持 `postMessage` 双语联动（`taskhub_set_lang`）、自适应高度（`taskhub_height`）、一键「同步宿主参数」与 2 步内联「断开连接」（断开后立即吊销令牌、切回主视图并隐藏导航入口）。

---

## 快速上手

### 1. 环境准备
- **操作系统**：Windows 10 / 11
- **Python**：3.10 及以上
- **可选隧道工具**：将 [`ngrok`](https://ngrok.com/) 和/或 [`cloudflared`](https://developers.cloudflare.com/cloudflare-one/connections/connect-networks/downloads/) 加入 `PATH`（或通过 `winget` 安装）
- **可选浏览器**：Microsoft Edge 或 Google Chrome（用于书信风无边框 App-Mode 窗口；未安装时自动回退系统默认浏览器）

### 2. 安装依赖

```powershell
git clone <your-repo-url> C:\path\to\pc-edge-gateway
cd C:\path\to\pc-edge-gateway
pip install -r requirements.txt
```

### 3. 复制并填写示例配置

真实运行配置均已加入 `.gitignore`，复制脱敏模板并按需修改：

```powershell
Copy-Item routes.example.json routes.json
Copy-Item modules.example.json modules.json
# 可选：启用零密钥 HMAC 路由变更邮件播报
Copy-Item notify_mail.example.json notify_mail.json
```

### 4. 启动桌面托盘或命令行

#### 方式 A：启动桌面托盘与书信风控制台（推荐）

```powershell
# 并行拉起缺失平面，驻留系统托盘并弹出书信风控制台窗口
pythonw edgedock_app.py

# 仅最小化驻留系统托盘（不弹窗）
pythonw edgedock_app.py --tray-only

# 仅打开已运行实例的控制台窗口
python edgedock_app.py --open-only

# 重新生成多分辨率 edgedock.ico / edgedock_256.png / edgedock_64.png
python edgedock_app.py --generate-icon
```

#### 方式 B：PowerShell / CLI 模式

```powershell
# 本地并行验证模式（仅启动网关与控制台，不启公网隧道）
.\start_gateway.ps1 -Daemon -NoTunnel
Invoke-RestMethod http://127.0.0.1:18080/_gateway/health

# 后台托管启动网关与公网隧道
.\start_gateway.ps1 -Daemon

# 优雅停止网关与隧道（自动注销 Worker KV 注册目标）
.\start_gateway.ps1 -Stop
```

也可直接调用并行平面启动器：

```powershell
python gateway_daemon.py                # 启动网关、控制台与隧道
python gateway_daemon.py --no-tunnel    # 仅启动网关与控制台
python gateway_daemon.py --stop         # 停止网关与隧道
```

可通过环境变量 `EDGE_GATEWAY_PYTHON` 指定 `start_gateway.ps1` 使用的 Python 解释器，通过 `EDGE_GATEWAY_ROUTES` 指定自定义路由配置文件路径。

### 5. 运行红队安全与协议回归测试

```powershell
python -m unittest test_gateway.py -v
```

---

## 配置文件说明

### `routes.json`（参考 [`routes.example.json`](./routes.example.json)）

| 字段 | 类型 | 默认值 | 说明 |
| :--- | :--- | :--- | :--- |
| `listen_host` / `listen_port` | `string` / `int` | `"127.0.0.1"` / `18080` | 数据平面 `gateway_server.py` 监听地址与端口。 |
| `console_host` / `console_port` | `string` / `int` | `"127.0.0.1"` / `18081` | 隔离控制台 `console_server.py` 回环监听地址与端口。 |
| `public_url` | `string` | `""` | 规范公网 HTTPS 入口（用于锁定 `X-Forwarded-Proto/Host` 防投毒）。 |
| `max_sse_clients` | `int` | `16` | 数据平面允许的最大并发 `text/event-stream` 连接数。 |
| `tunnel` | `object` | `{}` | 主隧道配置：`provider`（`"ngrok"` / `"cloudflared"` / `"none"`）、`ngrok_domain`、`cloudflared_mode`（`"quick"` \| `"named"`）、`cloudflared_named`、`protocol`（`"http2"` \| `"quic"`）。 |
| `extra_tunnels` | `array` | `[]` | 辅助隧道数组：含 `id`、`enabled`、`provider`、`cloudflared_mode`、`protocol`、`rate_limit_cooldown_s`（默认 `600`）及可选 `discovery`（`register_url`、`register_secret`、`target_path`、`heartbeat_ttl_s`、`token_hashes`）。 |
| `routes` | `array` | `[]` | 前缀路由规则数组，按 `prefix` 长度降序匹配（`/` 恒为兜底）。字段：`id`、`prefix`、`upstream`、`strip_prefix`、`deny_paths`、`oauth_mcp_path`、`sse_paths`。 |

### `modules.json`（参考 [`modules.example.json`](./modules.example.json)）

`"modules"` 数组中每条记录声明一个由 `module_manager.py` 托管的本地计算模块：

- **核心字段**：`id`、`name`、`subtitle`、`category`、`enabled`、`auto_start`、`route_prefix`、`health_url`、`workdir`、`start_script`、`port`。
- **可选能力 `capabilities`**：`"health"`、`"keys"`、`"leases"`、`"kill_switch"`、`"skills"`、`"agents"`。
- **可选路径**：`config_path`（用于脱敏展示密钥、本地 HMAC 签名与同步发现哈希）、`skill_dir`、`skill_zips`。

### `notify_mail.json`（参考 [`notify_mail.example.json`](./notify_mail.example.json)）

配置零密钥 HMAC-SHA256 路由变更邮件播报（`enabled`、`preset`、`smtp_host`、`smtp_port`、`security`（`"ssl"` \| `"starttls"`）、`username`、`password`、`from_addr`、`recipients`、`subject_prefix`、`min_interval_s`）。也可直接在本地控制台界面配置（`/_api/mail/config` 永不回传明文 SMTP 密码）。

---

## 接口总览

### 数据平面（`127.0.0.1:18080`）
- `GET /_gateway/health` — 健康探活（本机支持 `?shallow=1` 轻量探活；公网请求零路由泄露）。
- `GET /_console` — 仅本机直连返回 `307` 重定向至 `http://127.0.0.1:18081/_console`（公网恒返 `404`）。
- `/{full_path:path}` — 按 `routes.json` 规则执行的反向代理主引擎。

### 隔离控制台（`127.0.0.1:18081`，仅本机回环）
- `GET /`、`GET /_console` — 书信风控制台界面（`console_ui.html`）。
- `GET /_console/health` — 控制平面健康探活。
- `GET /_api/overview` — 聚合所有平面、隧道、路由、`custom_ingress`、模块、脱敏邮件配置与近期 ngrok 流量的实时概览。
- `GET /_api/ingress/config` — 返回脱敏的四层入口配置（含 `direct.listen_host`/`firewall_ready`/`ddns`、`ngrok`、`cloudflare`、`custom`）。
- `POST /_api/ingress/direct/oneclick` — 本机免费外网穿透一键配置（`0.0.0.0` 监听、Windows 防火墙、DuckDNS/Dynv6 DDNS、CGNAT 自动兜底）。
- `POST /_api/ingress/custom/save`、`POST /_api/ingress/custom/delete`、`POST /_api/ingress/custom/probe`、`POST /_api/ingress/custom/restart` — 第 4 层自定义域名（外部反代 / CF Named Tunnel / FRP 托管）、前置门禁头、托管隧道重启与连通性测速。
- `POST /_api/planes/{plane_id}/action` — 独立启停/重启 `gateway`、`tunnels` 或 `console` 平面。
- `POST /_api/tunnels/{tunnel_id}/restart` — 立即换新指定隧道（可跳过 429 冷却窗）。
- `POST /_api/modules/{module_id}/action` — 执行模块动作（`start`、`stop`、`kill_switch`、`resume`、`open_skill_dir`、`reveal_key`）。
- `POST /_api/modules/{module_id}/agents`、`PATCH`/`DELETE /_api/modules/{module_id}/agents/{agent_id}`、`GET /_api/modules/{module_id}/agents/{agent_id}/export` — 下游 Agent 管理与发现哈希自动同步。
- `POST /_api/autostart` — 开关 Windows `HKCU\Software\Microsoft\Windows\CurrentVersion\Run` 登录托盘自启。
- `GET` / `POST /_api/mail/config`、`POST /_api/mail/test` — 配置并测试零密钥 HMAC 路由播报邮件。
- `GET /_api/host/protocol/v1/apps`、`POST /_api/host/protocol/v1/connect`、`POST /_api/host/protocol/v1/apps/{app_id}/sync`、`DELETE /_api/host/protocol/v1/apps/{app_id}` — Host-App Protocol v1 正规连接握手、动态应用列表、参数同步与断开解绑（未连接时隐藏导航入口，零跨目录读盘）。
- `GET /_api/host/protocol/v1/context`、`POST /_api/host/protocol/v1/mail/send` — 持 `X-EdgeDock-App-Token: edk_*` 鉴权的协议参数复用端点，供已连接独立程序复用公网入口与零密码邮件中继。
- `GET /_embed/task-hub/admin?embed=1` — 同源嵌入代理，将已正式连接的独立程序无缝嵌入 EdgeDock 控制台。

---

## 开源协议

本项目基于 [MIT License](./LICENSE) 开源。

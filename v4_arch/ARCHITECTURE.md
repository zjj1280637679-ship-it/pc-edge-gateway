# pc-edge-gateway v4 载体优先架构蓝图（Carrier-First Architecture）

本文档定义 `D:\pc-edge-gateway\v4_arch\` 的 v4 架构设计、核心不变量以及从 v3 的无损分阶段切换方案。v4 目录完全独立，不修改任何现有 v3 生产文件，也不中断当前运行中的 `:18080`、`:18081`、`:18765`、`:4040` 服务。

## 一、v3 痛点 → 范畴错误 → v4 上游载体映射

| v3 痛点 | 根因（范畴错误） | v4 上游载体（构造即消除） |
| :--- | :--- | :--- |
| 邮件/通知雪崩、重复触发 | 无单飞/防抖/退避，裸守护线程竞态，URL 列表顺序敏感 | `RouteReconciler`（单协调线程 + `Condition` + `desired_set != last_acked_set` 无序集合不变量） |
| `find_cloudflared()` / `find_ngrok()` 缺失被吞没 | 裸 `except Exception: pass` 造成静默降级 | `HealthState` + `StageResult` + `run_stage()`（四态显式结果，启动自检失败即显式报错） |
| 隧道厂商偏好硬编码、故障切换脆弱 | 把特定隧道实现当特例而非对等节点 | `PeerChannel` + `PeerChannelRegistry`（按健康层级→延迟→ID 无偏选择，支持 `default_tunnel` / `named_tunnel` / `overlay` / `local_direct` / `upnp` 对等选路） |
| 路由与 `task-hub` / `/pc-bridge/mcp` 双向硬编码 | 传输层与业务应用名耦合，缺少契约校验 | `RouteRule` + `DeclarativeRouter`（严格 schema 校验，`path_prefix`/`path_regex`、鉴权策略、SSE 标志与允许方法全配置驱动） |
| 双实例竞争、`runtime.json` 读写损坏、BOM 异常 | 缺少跨进程文件锁、非原子写入、未兼容 UTF-8 BOM | `SingleInstanceLock`（Windows `msvcrt.locking`）+ `SequenceStore`（`utf-8-sig` 读取 + `fsync` + `os.replace` 并重试 `WinError 5/32`） |
| 路由通知可重放、可篡改、旧协议迁移难 | 缺少统一签名与单调序号校验 | `MonotonicEnvelope`（`v1.<b64url>.<hmac>`、`hmac.compare_digest`、`(epoch, seq)` 单调推进，并兼容旧 `---BEGIN-EDGEDOCK-ROUTE---` 双读） |
| `warmup_s` 盲睡、系统时钟跳变破坏退避 | 用墙钟或盲睡控制状态机，阻塞派发无 TTL 回收 | 双时基设计：`time.monotonic()` 严格用于防抖/冷却/退避/`in_flight` TTL；墙钟仅用于日志与信封元数据；派发在独立工作线程执行，超时立即回收 |

## 二、核心不变量与状态迁移

1. **状态机四态封闭**：任意阶段或通道仅处于 `OK`、`DEGRADED`、`SUSPENDED`、`FAILED` 之一；任何未捕获异常必被 `run_stage()` 转化为携带 `reason=type(exc).__name__` 与 `detail` 的 `FAILED`。
2. **调和不变量**：`RouteReconciler` 以 `desired_set != last_acked_set`（`frozenset[str]`）作为唯一待调和判据。
   - **零丢更新**：冷却期（`cooldown_s`）内到达的新集合不会被丢弃，而是推迟到 `max(debounce_due, cooldown_due, retry_due)` 后补发。
   - **单飞与世代号**：每次派发递增 `_in_flight_gen`。若派发挂起超过 `in_flight_ttl_s`，协调线程主动将其标记超时并推进退避；过期线程迟到的回调因世代号不匹配被安全丢弃。
3. **游标单调性**：`SequenceStore` 仅接受严格大于当前 `(epoch, seq)` 的推进；等于或小于当前游标的信封一律按重放/过期拒绝。
4. **回环安全边界**：`gateway_v4.py` 强制校验客户端 IP 为回环地址、`Host` 属于 `{127.0.0.1, localhost, ::1, [::1]}`（防 DNS Rebinding），且拒绝任何 `X-Forwarded-*` 请求头（返回 `403`）。
5. **被动找回与最小暴露**：`POST /recover` 默认静默，必须通过恒定时间口令校验（缺失/错误返回 `401`），且仅通过 `RouteReconciler` 合并投递至已登记接收端（`inbox.jsonl`）。

## 三、从 v3 到 v4 的无损分阶段切换计划

1. **阶段 0（已完成 · 零风险并行）**
   - 在 `D:\pc-edge-gateway\v4_arch\` 内完成 6 大载体、`gateway_v4.py` 与 `test_v4.py` 全量验证。
   - 保持 `gateway_daemon.py`、`tunnel_coordinator.py`、`route_notifier.py`、`ingress_setup.py` 原状运行。
2. **阶段 1（影子双读 · 替代 `route_notifier.py` 的状态机）**
   - 让现有事件源同时向 v4 `RouteReconciler` 与 `SequenceStore` 写入（仅落盘至 `inbox.jsonl` 影子收件箱），验证零雪崩、游标跨重启连续递增及旧 `---BEGIN-EDGEDOCK-ROUTE---` 双读兼容。
3. **阶段 2（通道对等接入 · 替代 `tunnel_coordinator.py`）**
   - 将默认隧道、命名隧道、SSH 备用反向隧道（`ssh_backup.py`，严格白名单 + 钉死 `known_hosts` + 独立短期令牌）及覆盖网络注册进 `PeerChannelRegistry`，统一用 `HealthState` 上报探活延迟与失败原因；无外部公网入口时诚实回报 `DEGRADED`（`no_public_ingress`），消除 `local_only` 假绿灯与 `find_cloudflared()` 类静默降级。
4. **阶段 3（声明式路由接管 · 替代 `gateway_daemon.py` 与 `ingress_setup.py`）**
   - 将原有业务路径迁移为外部声明式路由配置，经 `DeclarativeRouter.from_config()` 严格校验后在独立回环端口启动 `gateway_v4.py` 灰度切流。
   - 确认 `/status` 五栏（环境 / 通道 / 鉴权 / 找回 / 最近异常）、`/events` SSE 与 `/recover` 均稳定达标后，再切换上游转发并保留 v3 回滚开关。

## 四、用户使用生命周期（User Arc）

安装包形态、零黑框 GUI/CLI 双轨分离、`/health` 就绪门禁、自动浏览器闭环、`HKCU` 卸载注册与禁止反模式详见 [USER_ARC.md](USER_ARC.md)。


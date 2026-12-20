# EdgeLite v4 双弧线用户使用生命周期设计（USER_ARC）

本文档定义 `EdgeLite v4`（`pc-edge-gateway` v4 载体优先架构）从获取安装包到日常运维、升级与卸载的完整 **双弧线用户生命周期（Dual-Arc User Lifecycle）**。所有交互设计遵循“上游载体优先、零启动仪式、禁止伪多步向导”原则，并严格隔离 GUI 轨道与 CLI 轨道。

## 一、双轨分离原则（Dual-Track Separation）

| 轨道 | 入口载体 | 适用场景 | 交互与退出契约 |
| :--- | :--- | :--- | :--- |
| **GUI 零黑框轨道** | `Install_EdgeLite_v4.vbs` / `Uninstall_EdgeLite_v4.vbs` / 桌面快捷方式 `EdgeLite v4 状态面板.lnk` | 普通用户双击安装、打开面板、从系统“已安装应用”卸载 | 使用 `WScript.Shell.Run(..., 0, False)` 配合 `powershell -WindowStyle Hidden -NonInteractive -Gui`，**零黑框、零 `pause`、零 `Read-Host`**；成功静默并自动打开浏览器，仅在失败或卸载确认时弹出原生 `MessageBox` |
| **CLI 可审计轨道** | `install.ps1` / `uninstall.ps1`（不传 `-Gui`） | 自动化部署、回归测试、排障与 CI 审计 | 无弹窗阻塞，输出清晰步骤日志，返回确定性退出码（`0` 成功 / `1` 失败）；支持 `-Port`、`-InstallRoot`、`-SkipDesktopShortcut`、`-SkipBrowser`、`-NoStart`、`-PurgeData`、`-KeepData` |

> **说明**：由于当前构建机未安装 Inno Setup（`ISCC.exe`），默认交付纯 ASCII 入口的零黑框安装包 `EdgeLite_v4_Installer.zip`，彻底规避 `cmd.exe` 黑框、`chcp 65001` 编码异常与中文 `.cmd` 文件名问题。若目标构建机后续安装 `ISCC.exe`，可直接在同一 `installer/` 源上编译 `PrivilegesRequired=lowest` 的单文件 `EdgeLite_v4_Setup.exe`。

## 二、完整六段用户弧线与载体映射

| 阶段 | 传统反模式（范畴错误） | v4 上游载体设计 | 用户可感知结果 |
| :--- | :--- | :--- | :--- |
| **1. 获取（Acquire）** | 安装包混入本机配置、密钥、日志或依赖复杂前置下载 | 单一零密钥 `EdgeLite_v4_Installer.zip`（白名单打包，严格排除 `config.json` / `runtime.json` / `endpoint.json` / `notify_mail.json` / `routes.json` / `secret.txt`） | 安心下载解压，零凭据泄露风险 |
| **2. 启动与安装（Launch & Install）** | 双击 `.cmd` 闪黑框、结尾 `pause` 挂死、中文文件名乱码、覆盖安装报端口占用 | `Install_EdgeLite_v4.vbs`（纯 ASCII、零黑框）→ `install.ps1 -Gui`；自动按命令行归属停止仅属于同一 `$InstallRoot` 的旧 v4 进程（绝不触碰 v3），幂等更新 `app\` 并保留 `data\` | 双击后无黑框、无等待按键、可重复覆盖升级 |
| **3. 首次运行与就绪门禁（First Run & Readiness Gate）** | 后台拉起即假装成功，端口冲突/Python 缺失时静默失败 | `Start-Process -WindowStyle Hidden` 无窗启动后台守护进程，主动轮询 `http://127.0.0.1:<port>/health` 直至 HTTP `200` 且 `status == "ok"`；超时或环境缺失时弹出原生错误对话框并附上日志路径 | 真绿灯才算成功；失败立刻给原因与日志位置 |
| **4. 成功闭环（Success Closure）** | 安装完毕打印一行 URL 后要求用户手动复制打开、按任意键关闭 | `/health` 绿灯后立即自动调用默认浏览器打开 `http://127.0.0.1:18090/status`，顶部显示醒目绿色 **“已就绪 · 正在运行”** 横幅；脚本自然退出，不残留任何窗口 | 无需找地址、无需按任意键，打开即确认可用 |
| **5. 日常运维（Ongoing Operation）** | 每次查看状态都要跑命令或弹黑框；页面充满内部术语 | 桌面创建无黑框 `.lnk` 快捷方式（`EdgeLite v4 状态面板.lnk` → `wscript.exe open_panel.vbs`）；`/status` 页面采用通俗中文五栏（环境 / 通道 / 鉴权 / 找回 / 最近异常），提供单栏重试与刷新，隐藏内部配置键名 | 像普通桌面应用一样一键直达、一眼看懂 |
| **6. 升级与卸载（Upgrade & Uninstall）** | 只能手动删目录；系统设置里找不到程序；卸载时 `Read-Host` 阻塞或残留端口监听 | 注册用户级 `HKCU\Software\Microsoft\Windows\CurrentVersion\Uninstall\EdgeLite_v4`（无需 UAC）；再次运行安装脚本即平滑升级；`uninstall.ps1` 支持保留数据（默认）或 `-PurgeData` 彻底清理，并验证端口已释放与注册表项已移除 | 可在 Windows“已安装的应用”中直接管理，卸载干净不伤 v3 |

## 三、明令禁止的反模式（Banned Anti-Patterns）

1. 禁止在双击安装/打开面板/卸载流程中使用 `pause` 或任何等待键盘输入的阻塞命令。
2. 禁止在 GUI 轨道（`-Gui`）中使用 `Read-Host`；需要用户决策（如卸载时是否删除 `data\`）必须使用原生 Windows `MessageBox`。
3. 禁止残留黑框 `cmd.exe` 或可见 PowerShell 窗口。
4. 禁止在未实测 `/health` 返回 HTTP `200` 前向用户宣告“安装成功”或“已启动”。
5. 禁止在用户可见的状态面板中泄露内部变量名、英文状态枚举或调试堆栈（除非作为可复制的排障日志路径）。
6. 禁止以任何方式读取、停止、修改或打包现有 v3 生产服务（`:18080`、`:18081`、`:18765`、`:4040`）及其配置文件。

## 四、目录与注册表布局（用户级、零 UAC）

- 程序目录：`%LOCALAPPDATA%\EdgeLite_v4\app\`（可幂等覆盖）
  - `v4_arch\`（核心载体与网关源码）
  - `run_gateway.py`（回环独立运行入口）
  - `open_panel.ps1` / `open_panel.vbs`（无黑框状态面板启动器）
  - `stop_gateway.ps1`（安全停止仅归属于本目录的 v4 进程）
- 数据目录：`%LOCALAPPDATA%\EdgeLite_v4\data\`（升级默认保留，卸载可选清空）
  - `secret.txt`（本机首次启动自动生成的随机口令）
  - `sequence.json`（单调序号游标）
  - `runtime.json`（当前运行 PID 与端口信息，停止后自动清理）
  - `gateway.lock`（跨进程单实例锁）
  - `gateway.log` / `gateway.err.log`（运行日志）
- 系统集成（`HKCU`，无需管理员权限）：
  - 注册表：`HKCU\Software\Microsoft\Windows\CurrentVersion\Uninstall\EdgeLite_v4`
  - 桌面快捷方式：`EdgeLite v4 状态面板.lnk`
  - 卸载入口：`%LOCALAPPDATA%\EdgeLite_v4\Uninstall_EdgeLite_v4.vbs`（CLI：`uninstall.ps1`）

## 五、轻依赖策略（Zero-Preinstall Backend + Browser App Window Frontend）

为避免打包 Electron / WebView2 / Qt 等动辄数百 MB 的重型 GUI 框架，EdgeLite v4 采用 **“零重型前端依赖 + 最小本地宿主”** 分层策略：

1. **职责切分边界（Split Boundary）**
   - **前端（浏览器沙盒）**：承担 100% 的状态面板、引导说明与交互操作。通过 Chromium 的独立应用窗口模式（`--app=`）启动，呈现无地址栏、无标签页栏的类原生桌面窗口体验，零 Electron / GUI 框架体积膨胀。
   - **后端（最小 OS 原生宿主）**：仅负责本机回环端口监听、守护进程生命周期、健康门禁与隧道调度，不耦合任何图形界面库。
2. **面板打开回退阶梯（Fallback Ladder）**
   - 安装完成自动打开与点击桌面 `EdgeLite v4 状态面板.lnk` 统一按以下顺序探测并启动（全程零黑框、零 `pause`）：
     1. **Chrome 独立应用窗口**：探测 `Program Files`、`Program Files (x86)` 与 `%LOCALAPPDATA%` 下的 `Google\Chrome\Application\chrome.exe`，以 `--app=http://127.0.0.1:18090/status --window-size=920,700` 启动。
     2. **Edge 独立应用窗口**：若未找到 Chrome，探测上述目录下的 `Microsoft\Edge\Application\msedge.exe`，以 `--app=http://127.0.0.1:18090/status --window-size=920,700` 启动。
     3. **系统默认浏览器回退**：若两者均不可用，回退为 `Start-Process <status_url>` 交由系统默认浏览器打开。
3. **为何不使用 Chrome 扩展（Extension）**
   - 浏览器扩展受限于安全沙盒，无法直接监听本机端口、管理守护进程或拉起本地隧道；若采用扩展方案，仍必须额外开发并注册一个 **Native Messaging Host** 可执行文件，反而多出一条“浏览器 ↔ 扩展 ↔ Native Host ↔ 网关”的双层桥接链与注册表/权限维护成本。
4. **后续后端演进路线（Future Evolution Path）**
   - 当前版本使用用户机已安装的 Python 3.10+ 运行 `run_gateway.py`；后续可将后端进一步演进为**零前置依赖的单文件可执行程序**（如借助 Windows 内置 `csc.exe` 编译轻量宿主，或使用 Go / Rust 静态编译单文件 `.exe`），彻底消除对 Python 环境的依赖。
   - **前端零改动复用**：无论后端载体如何演进，前端始终保持同一套基于 `/status` 的浏览器 `--app=` 独立窗口界面。

## 六、三个开放原语占位槽（原语占位但不闭合）

为在不引入重型依赖（`pystray` / Electron / PyInstaller / 外部构建器）的前提下保留清晰的桌面化演进接缝，EdgeLite v4 针对桌面体验的三个缺口定义了**最小、声明式、可观测、可热替换**的原语占位槽，并全部通过 `GET /status?format=json` 对外暴露只读元数据（`presence` / `app_identity` / `distribution`）：

| 原语槽 | 当前最小零依赖实现 | 契约与观测点 | 未来无缝替换路径 |
| :--- | :--- | :--- | :--- |
| **1. 常驻存在感原语 (`Presence Slot`)** | `v4_arch/presence_slot.py` 定义 `PresenceAdapter` 协议与 `NoopPresence` 回退；可选 `installer/tray_icon.ps1`（仅使用内置 `System.Windows.Forms.NotifyIcon` + `System.Drawing`），通过 `tray.pid` 追踪生命周期 | `/status` JSON 的 `presence` 字段返回 `kind`、`active`、`pid`、`capabilities`、`replaceable_by`；`install.ps1` 支持 `-NoTray` 禁用，托盘异常绝不阻断后台守护进程 | 替换为 Rust / Go / Tauri 原生托盘壳时，只需实现同一 `PresenceAdapter` 语义与 `tray.pid`（或替换启动入口），网关零重写 |
| **2. 应用标识与图标原语 (`App Identity & Icon Slot`)** | `v4_arch/assets/edgelite.svg` 与多尺寸 `edgelite.ico`（16/32/48/256）；`gateway_v4.py` 提供 `GET /favicon.svg` 与 `GET /manifest.json` 并在 `_render_status_html()` 中引用；桌面 `.lnk` 与 `HKCU` `DisplayIcon` 指向 `app\assets\edgelite.ico` | `/status` JSON 的 `app_identity` 字段统一暴露 `app_id`、`name`、`short_name`、`version`、`icon_url`、`manifest_url` | 后续接入品牌视觉资产或 PWA / 原生窗口壳时，只需替换 `assets/` 与 `APP_IDENTITY` 常量，所有入口同步生效 |
| **3. 分发与信任清单原语 (`Distribution & Trust Manifest Slot`)** | `build_installer.ps1` 在严格机密白名单审计后生成 `dist_manifest.json`（含 `schema_version`、`app_id`、`version`、`carrier`、`trust` 及全部打包文件的 `path` / `size` / `sha256`），并同步构建双单文件零解压载体：`EdgeLite_v4_Setup.exe`（`single_exe_csc`）与 `Install_EdgeLite_v4.ps1`（`self_extract_ps1`） | `/status` JSON 的 `distribution` 字段只读汇总 `carrier`、`trust`、`file_count` 与 `manifest_present` | 未来升级为 Inno Setup / MSIX 或接入 Authenticode / Minisign 签名时，只需更新 `carrier.kind` 与填充 `trust.status` / `trust.signature_slot` |

### 单文件零解压载体（Single-File Zero-Unzip Carriers）

在保留 `dist\EdgeLite_v4_Installer.zip`（含 `dist_manifest.json`、`FORBIDDEN_COUNT=0`）作为审计负载的同时，`build_installer.ps1` 零第三方依赖地生成两个可直接双击运行的单文件交付载体：

| 载体模式 (`carrier.kind`) | 文件名 | 构建方式 | 安全与零黑框保障 |
| :--- | :--- | :--- | :--- |
| **`single_exe_csc`** | `EdgeLite_v4_Setup.exe` | Windows 内置 `.NET Framework csc.exe`（`/target:winexe`、`/win32icon:assets\edgelite.ico`、`/resource:payload.zip,payload.zip`） | **OS 级零黑框保证**（`/target:winexe` 无控制台子系统）；内置 `EXPECTED_SHA256` 常量，解压至唯一 `%TEMP%\EdgeLite_v4_setup_<guid>` 前强制校验；安装期间展示居中无边框 teal 进度卡（`"正在安装 EdgeLite v4..."`），以 `-WindowStyle Hidden -NonInteractive -File install.ps1 -Gui` 静默执行并在 `finally` 中自动清理临时目录；仅在失败时弹出原生 WinForms `MessageBox`（含退出码与日志路径提示）；支持 `--no-tray` / `-NoTray` 透传 |
| **`self_extract_ps1`** | `Install_EdgeLite_v4.ps1` | UTF-8 BOM 自解压 PowerShell 脚本，内嵌 Base64 编码的审计负载与 `PAYLOAD_SHA256` 常量 | **完全可读可审计、零解压、零 `pause`**；解压至唯一 `%TEMP%\EdgeLite_v4_sfx_<guid>` 前强制校验 SHA-256；`finally` 自动清理并返回真实退出码 |

**`Install_EdgeLite_v4.ps1` 命令行参数：**
- `-VerifyOnly`：仅校验内嵌负载的 SHA-256 完整性并退出（`0` 通过 / `2` 校验失败），不执行安装。
- `-NoTray`：透传 `-NoTray` 至 `install.ps1`（禁用系统托盘图标）。
- `-Gui`：启用无黑框 GUI 模式与失败弹窗（无参数从资源管理器启动时默认开启）。
- `-Quiet`：静默 CLI 模式（禁止弹窗，适合自动化部署与 CI）。
- `-SkipBrowser` / `-SkipDesktopShortcut`：透传至 `install.ps1`。



## 七、绘本级直觉图标、热区层级与零依赖多语言规范（v4.1 UI Upgrade）

为让初次接触的普通用户（甚至学龄前儿童视角）一眼看懂每个状态与操作，状态面板（`gateway_v4.py` `_render_status_html()`）遵循以下经过实证检验的视觉语义与可用性规则（全部内联 SVG + 原生 JS，**零外部 CDN 依赖**）：

1. **视觉语义与绘本级具象图标依据**
   - **双重编码理论（Paivio）与图片优势效应（Picture Superiority Effect, NN/g）**：具象实物图像同时激活视觉与语言双通道记忆，显著优于纯文字或抽象符号；高价值图标置于首屏上方以提升可发现性。
   - **情感几何（Molly Bang *Picture This*）**：大圆角（`stroke-linecap="round"` / `stroke-linejoin="round"`、`stroke-width="2"`）与柔和粉彩底色传递安全与从容；锐角与警示珊瑚红（`coral`）仅严格保留给“停止指引”与“异常”状态。
   - **NN/g 图标可用性准则**：几乎不存在绝对“通用”的孤立图标，因此遵循“5 秒具象法则”——所有分区标题、状态行、扩展胶囊与操作按钮均采用**具象实物隐喻**（笑脸盾牌/沙漏/警示铃、房屋、托盘屏幕、介绍函卡、双页复制、听诊器、插头、钥匙、救生圈、路标、拱门隧道、信封、纸箱），并**始终配对简短文字标签**消除歧义、放大点击热区。

2. **彩色圆角底色语义编码（Squircle Chips）**
   - **绿（`green`）**：就绪、健康、后台托管存活。
   - **蓝（`blue`）**：核心控制、复制介绍函、刷新、运行环境。
   - **琥珀（`amber`）**：鉴权钥匙、启动/降级提示、找回扩展。
   - **青（`teal`）**：系统托盘、连通性复核、运行摘要。
   - **紫（`purple`）**：网络通道、监听端口、语言切换地球仪。
   - **珊瑚红（`coral`）**：仅用于安全停止/卸载指引与待处理异常。

3. **热区布局层级（Hot-Zone Layout Hierarchy）**
   - **Hero 状态栏下方、双栏诊断上方**增设独立高亮热区 **「后台托管与快捷操作」**（6 格触控友好卡片）：
     - `后台托管`（房屋 + 脉冲绿点，显示实时 `PID` 与端口）
     - `托盘常驻`（屏幕铃铛，显示运行/关闭状态）
     - `复制介绍函`（介绍函图标 → 本机点击调用严格回环 `GET /api/intro` 复制**含实时网址与 `data\secret.txt` 密钥**的介绍函并引导访问 `/skill`，按钮变为绿色对勾 `已复制介绍函`）
     - `刷新状态`（双循环箭头）
     - `重新检查`（听诊器，调用 `POST /retry/channels`）
     - `停止 / 卸载指引`（电源插头，**防误触设计**：绝不因误点直接终止服务，仅展开内联安全指引条）

4. **零依赖多语言切换（`中文 / EN / 日本語`）**
   - 顶栏内置紧凑地球仪下拉切换器，纯 JS `I18N` 字典原地更新全部可见文案、无障碍提示、运行时长与 Toast 语言；默认服务端渲染保持 `zh-CN`（兼容全部中文 `test_v4.py` 断言），用户偏好持久化于 `localStorage.edgelite_lang`。
   - **可扩展皮肤系统（`data-skin` + `SKINS` 注册表，零暗黑模式）**：提供 **`白纸`（Clean Paper）/ `暖黄`（Warm Parchment）/ `液态玻璃`（Apple Liquid Glass）** 三套明亮浅色皮肤，偏好持久化于 `localStorage.edgelite_skin`（自动迁移旧版 `localStorage.edgelite_theme`）。其中 `液态玻璃` 严格遵循 Apple HIG 液态玻璃克制原则：**仅在悬浮顶栏、皮肤/语言切换胶囊、主按钮 `复制介绍函` 与次要胶囊控件上使用毛玻璃与高光边（含单枚 `color-interpolation-filters="sRGB"` 的微弱 SVG 边缘光泽滤镜）**，内容卡片维持高不透明乳白磨砂表面、`技能文档` 编辑区保持纯白可读，确保零嵌套玻璃、文字对比度远高于 `4.5:1`。

5. **介绍函动态复制与零密钥分发契约**
   - **安装包与静态页面零密钥**：`EdgeLite_v4_Installer.zip`、`EdgeLite_v4_Setup.exe`、`/status?format=html`、`/status?format=json`、`/manifest.json` 与 `/skill` 严禁包含任何真实密钥值。
   - **本机点击复制介绍函（含网址与密钥）**：`复制介绍函` 按钮在用户本机点击时调用严格回环端点 `GET /api/intro`（拒绝非 `127.0.0.1` / `::1` 及任何 `X-Forwarded-*` / `CF-Connecting-IP` / `Forwarded` 代理头，返回 `Cache-Control: no-store`），动态读取实时可达地址与 `data\secret.txt` 并写入剪贴板（若缺失则返回明确错误提示而不伪造密钥），同时引导接入方访问 `<url>/skill` 获取完整技能文档。

6. **反均等卡片主角层级（Hero-per-Card Visual Hierarchy）**
   - 每张主卡片严格只突出 **1 个 unmistakable 主角块**（更大面积、多层渐变/光晕主题感知内联 SVG 插画、醒目状态进度条或主 CTA），其余信息退居为更安静、更紧凑的次要行或胶囊，禁止等大平铺格子：
     - **后台托管与快捷操作**：大型 `后台托管` 主角卡（服务小屋插画 + 脉冲进度条 + `PID`/`:18090`/uptime + `#0B57D0` 实心主 CTA **`复制介绍函`**），下方为次要控制胶囊行（`托盘常驻`、`刷新状态`、`重新检查`、安全 `停止 / 卸载指引`）。
     - **通道**：首个活跃公网入口作为带地球/桥梁插画与信号条的主横幅；无公网入口时诚实标记 `DEGRADED`（`仅回环管理` / `no_public_ingress`，可启用 SSH 备用隧道），其余/待命通道折叠为底部细线行。
     - **运行摘要**：`环境`（本地健康度）作为带盾牌芯片插画与 `100% 就绪` 进度条的顶部主角块，`鉴权` / `常驻托盘` / `监听端口` 为次要细线行。
     - **找回与扩展**：`找回`（被动带外找回）占据非对称大卡（救生圈+钥匙插画与简明说明），`自定义域名` / `命名隧道` / `找回邮箱` 为右侧 `按需开启` 小胶囊。
     - **最近异常**：全宽焦距横幅（绿盾无异常或琥珀告警+醒目 `重新检查` 按钮），底栏 `分发与架构详情` 默认折叠收起。

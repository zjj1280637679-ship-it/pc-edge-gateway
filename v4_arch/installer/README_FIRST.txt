EdgeLite v4（零黑框独立安装包）
==================================

快速上手：
- 推荐方式：直接双击单文件安装器 EdgeLite_v4_Setup.exe（零解压、零黑框，无需额外保留 Install_EdgeLite_v4.ps1）。
- 审计备用方式：若使用源码压缩包 EdgeLite_v4_Installer.zip，先完整解压到任意文件夹，再双击 Install_EdgeLite_v4.vbs。
   - 全程无黑框、无“按任意键继续”卡顿。
   - 自动检查 Python 3.10+、幂等停止旧版 v4 实例并部署到用户目录。
   - 后台无窗启动服务并实测 /health 返回 HTTP 200 后，自动以独立应用窗口（Chrome --app / Edge --app，失败回退默认浏览器）打开绿色“已就绪 · 正在运行”状态面板。
   - 同时创建桌面快捷方式“EdgeLite v4 状态面板”并注册到 Windows“已安装的应用”（无需管理员权限）。

默认目录（程序与数据分离）：
- 程序目录：%LOCALAPPDATA%\EdgeLite_v4\app
- 数据目录：%LOCALAPPDATA%\EdgeLite_v4\data（含本机随机生成的口令、单调序号与运行日志）

安全与隔离：
- 零密钥安装包：分发包与静态源码不含任何真实配置、令牌或日志。本机运行时点击面板「复制介绍函」会通过严格回环接口 /api/intro 将当前网址与 data\secret.txt 密钥写入剪贴板，请勿公开分享或截图。
- 完全独立于现有 v3 服务（:18080 / :18081 / :18765 / :4040），不会读取、修改或中断它们。

命令行审计模式（无弹窗、返回退出码 0/1）：
  powershell -NoProfile -ExecutionPolicy Bypass -File .\install.ps1
  powershell -NoProfile -ExecutionPolicy Bypass -File .\uninstall.ps1 -PurgeData

卸载方式：
- 在 Windows“设置 -> 应用 -> 已安装的应用”中找到 EdgeLite v4 卸载，或双击 %LOCALAPPDATA%\EdgeLite_v4\Uninstall_EdgeLite_v4.vbs。

<#
.SYNOPSIS
    构建零密钥、零黑框、零解压的 EdgeLite v4 分发产物：
      1. dist\EdgeLite_v4_Installer.zip   (严格白名单审计负载 + dist_manifest.json)
      2. dist\Install_EdgeLite_v4.ps1     (单文件自解压可审计 PowerShell 安装脚本, UTF-8 BOM)
      3. dist\EdgeLite_v4_Setup.exe       (单文件原生 WinForms GUI 安装器, .NET csc.exe /target:winexe)
#>
[CmdletBinding()]
param(
    [string]$OutputDir = '',
    [switch]$CopyToDesktop,
    [string]$DesktopDir = 'E:\OneDrive\Desktop'
)

$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.IO.Compression.FileSystem

$v4Dir = Split-Path -Parent $MyInvocation.MyCommand.Path
$versionPath = Join-Path $v4Dir 'VERSION'
$AppVersion = '4.1.0'
if (Test-Path -LiteralPath $versionPath) {
    $rawVer = ([System.IO.File]::ReadAllText($versionPath, [System.Text.Encoding]::UTF8)).Trim()
    if ($rawVer) { $AppVersion = $rawVer }
}
$installerDir = Join-Path $v4Dir 'installer'
$assetsDir = Join-Path $v4Dir 'assets'
if ([string]::IsNullOrWhiteSpace($OutputDir)) {
    $OutputDir = Join-Path $v4Dir 'dist'
}
New-Item -ItemType Directory -Path $OutputDir -Force | Out-Null

$zipPath = Join-Path $OutputDir 'EdgeLite_v4_Installer.zip'
$sfxPs1Path = Join-Path $OutputDir 'Install_EdgeLite_v4.ps1'
$setupExePath = Join-Path $OutputDir 'EdgeLite_v4_Setup.exe'
$iconPath = Join-Path $assetsDir 'edgelite.ico'
$pngPath = Join-Path $assetsDir 'edgelite.png'
$cscPath = 'C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe'

$stageDir = Join-Path ([System.IO.Path]::GetTempPath()) ('edgelite_v4_build_' + [guid]::NewGuid().ToString('N'))
$utf8Bom = New-Object System.Text.UTF8Encoding($true)
$utf8NoBom = New-Object System.Text.UTF8Encoding($false)

try {
    # ------------------------------------------------------------------
    # 1. Stage audited payload & generate dist_manifest.json
    # ------------------------------------------------------------------
    New-Item -ItemType Directory -Path (Join-Path $stageDir 'v4_arch') -Force | Out-Null
    New-Item -ItemType Directory -Path (Join-Path $stageDir 'v4_arch\assets') -Force | Out-Null

    $coreFiles = @('__init__.py', 'carriers.py', 'http_framing.py', 'cloudflared_line.py', 'ngrok_line.py', 'ssh_backup.py', 'gateway_v4.py', 'dashboard.js', 'presence_slot.py', 'run_gateway.py', 'VERSION', 'ARCHITECTURE.md', 'USER_ARC.md', 'test_v4.py', 'test_lines.py', 'test_ssh_backup.py')
    foreach ($f in $coreFiles) {
        Copy-Item -LiteralPath (Join-Path $v4Dir $f) -Destination (Join-Path $stageDir "v4_arch\$f") -Force
    }

    $assetFiles = @('edgelite.svg', 'edgelite.ico', 'edgelite.png', 'hero_host.png', 'hero_channel.png', 'hero_env.png', 'hero_recovery.png', 'hero_ok.png')
    foreach ($af in $assetFiles) {
        $srcAsset = Join-Path $assetsDir $af
        if (-not (Test-Path -LiteralPath $srcAsset)) {
            throw "Missing required asset file: $srcAsset"
        }
        Copy-Item -LiteralPath $srcAsset -Destination (Join-Path $stageDir "v4_arch\assets\$af") -Force
    }

    $instFiles = @('install.ps1', 'uninstall.ps1', 'tray_icon.ps1', 'Install_EdgeLite_v4.vbs', 'Uninstall_EdgeLite_v4.vbs', 'README_FIRST.txt')
    foreach ($f in $instFiles) {
        $src = Join-Path $installerDir $f
        $dst = Join-Path $stageDir $f
        if ($f -like '*.ps1') {
            # Ensure UTF-8 BOM so Windows PowerShell 5.1 always decodes Chinese text reliably.
            $txt = [System.IO.File]::ReadAllText($src, [System.Text.Encoding]::UTF8)
            [System.IO.File]::WriteAllText($dst, $txt, $utf8Bom)
        } else {
            Copy-Item -LiteralPath $src -Destination $dst -Force
        }
    }

    # Strict forbidden-secret audit before emitting manifest or zipping
    $forbidden = @('config.json', 'runtime.json', 'endpoint.json', 'notify_mail.json', 'routes.json', 'secret.txt')
    $allFiles = Get-ChildItem -LiteralPath $stageDir -Recurse -File | Sort-Object FullName
    $manifestFiles = @()
    foreach ($af in $allFiles) {
        if ($forbidden -contains $af.Name.ToLowerInvariant()) {
            throw "SECURITY STOP: Forbidden secret file detected in staging: $($af.FullName)"
        }
        $rel = $af.FullName.Substring($stageDir.Length).TrimStart('\', '/').Replace('\', '/')
        $sha = (Get-FileHash -LiteralPath $af.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
        $manifestFiles += [ordered]@{
            path   = $rel
            size   = [int64]$af.Length
            sha256 = $sha
        }
    }

    # Emit Distribution & Trust Manifest Slot (dist_manifest.json)
    $distManifest = [ordered]@{
        schema_version = 1
        app_id         = 'local.edgelite.v4'
        version        = $AppVersion
        carrier        = [ordered]@{
            kind           = 'single_exe_csc'
            available      = @('single_exe_csc', 'self_extract_ps1', 'vbs_ps1_zip')
            replaceable_by = @('inno_setup', 'msix', 'single_exe_csc', 'self_extract_ps1')
        }
        trust          = [ordered]@{
            status            = 'unsigned'
            signature_slot    = $null
            supported_methods = @('authenticode', 'minisign')
        }
        files          = $manifestFiles
    }
    $manifestJson = ($distManifest | ConvertTo-Json -Depth 6) + "`n"
    [System.IO.File]::WriteAllText((Join-Path $stageDir 'dist_manifest.json'), $manifestJson, $utf8NoBom)

    if (Test-Path -LiteralPath $zipPath) {
        Remove-Item -LiteralPath $zipPath -Force
    }
    [System.IO.Compression.ZipFile]::CreateFromDirectory($stageDir, $zipPath, [System.IO.Compression.CompressionLevel]::Optimal, $false)

    $zipBytes = [System.IO.File]::ReadAllBytes($zipPath)
    $zipSha256 = (Get-FileHash -LiteralPath $zipPath -Algorithm SHA256).Hash.ToLowerInvariant()
    $zipBase64 = [Convert]::ToBase64String($zipBytes)

    # Wrap Base64 at 100 chars per line for readability & auditability
    $sbB64 = New-Object System.Text.StringBuilder
    for ($i = 0; $i -lt $zipBase64.Length; $i += 100) {
        $len = [Math]::Min(100, $zipBase64.Length - $i)
        [void]$sbB64.AppendLine($zipBase64.Substring($i, $len))
    }
    $zipBase64Wrapped = $sbB64.ToString().TrimEnd()

    # ------------------------------------------------------------------
    # 2. Build single-file self-extracting Install_EdgeLite_v4.ps1 (UTF-8 BOM)
    # ------------------------------------------------------------------
    $sfxTemplate = @'
<#
.SYNOPSIS
    EdgeLite v4 单文件自解压安装脚本（零解压、零黑框、内置 SHA-256 完整性自校验）。
.PARAMETER VerifyOnly
    仅校验内嵌负载的 SHA-256 完整性并退出（不安装）。
.PARAMETER NoTray
    透传 -NoTray 至 install.ps1（禁用系统托盘图标）。
.PARAMETER Gui
    启用 GUI 错误弹窗模式（无参数双击/启动时默认启用）。
.PARAMETER Quiet
    静默 CLI 模式（禁止弹窗，适合自动化脚本与 CI）。
.PARAMETER SkipBrowser
    透传 -SkipBrowser 至 install.ps1。
.PARAMETER SkipDesktopShortcut
    透传 -SkipDesktopShortcut 至 install.ps1。
#>
[CmdletBinding()]
param(
    [switch]$VerifyOnly,
    [switch]$NoTray,
    [switch]$Gui,
    [switch]$Quiet,
    [switch]$SkipBrowser,
    [switch]$SkipDesktopShortcut
)

$ErrorActionPreference = 'Stop'
try { [Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false) } catch {}

$PAYLOAD_SHA256 = '__PAYLOAD_SHA256__'
$PAYLOAD_BASE64 = __PAYLOAD_B64_BLOCK__

function Show-SfxError([string]$Message, [bool]$UseGui) {
    if ($UseGui) {
        try {
            Add-Type -AssemblyName System.Windows.Forms | Out-Null
            [System.Windows.Forms.MessageBox]::Show(
                $Message,
                'EdgeLite v4 安装失败',
                [System.Windows.Forms.MessageBoxButtons]::OK,
                [System.Windows.Forms.MessageBoxIcon]::Error
            ) | Out-Null
        } catch {}
    } else {
        Write-Host "[错误] $Message" -ForegroundColor Red
    }
}

function Get-BytesSha256Hex([byte[]]$Data) {
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try {
        $hashBytes = $sha.ComputeHash($Data)
        return ([BitConverter]::ToString($hashBytes)).Replace('-', '').ToLowerInvariant()
    } finally {
        $sha.Dispose()
    }
}

$useGui = ([bool]$Gui) -or (($PSBoundParameters.Count -eq 0) -and (-not $Quiet))
if ($Quiet) { $useGui = $false }

$tempDir = $null
$exitCode = 0

try {
    $cleanB64 = $PAYLOAD_BASE64 -replace '\s+', ''
    $payloadBytes = [Convert]::FromBase64String($cleanB64)
    $actualSha256 = Get-BytesSha256Hex $payloadBytes

    if ($actualSha256 -ne $PAYLOAD_SHA256) {
        $msg = "内嵌安装包 SHA-256 校验失败，已中止运行。`n期望: $PAYLOAD_SHA256`n实际: $actualSha256"
        Show-SfxError $msg $useGui
        exit 2
    }

    if ($VerifyOnly) {
        Write-Host "VERIFY_OK: SHA256=$actualSha256 BYTES=$($payloadBytes.Length)"
        exit 0
    }

    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $tempDir = Join-Path ([System.IO.Path]::GetTempPath()) ('EdgeLite_v4_sfx_' + [guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $tempDir -Force | Out-Null

    $tempZip = Join-Path $tempDir 'payload.zip'
    $extractDir = Join-Path $tempDir 'extracted'
    [System.IO.File]::WriteAllBytes($tempZip, $payloadBytes)
    [System.IO.Compression.ZipFile]::ExtractToDirectory($tempZip, $extractDir)

    $installScript = Join-Path $extractDir 'install.ps1'
    if (-not (Test-Path -LiteralPath $installScript)) {
        throw "解压后的安装包缺少 install.ps1。"
    }

    $argList = @(
        '-NoProfile',
        '-ExecutionPolicy', 'Bypass',
        '-NonInteractive'
    )
    if ($useGui) {
        $argList += @('-WindowStyle', 'Hidden')
    }
    $argList += @('-File', $installScript)
    if ($useGui) { $argList += '-Gui' }
    if ($NoTray) { $argList += '-NoTray' }
    if ($SkipBrowser) { $argList += '-SkipBrowser' }
    if ($SkipDesktopShortcut) { $argList += '-SkipDesktopShortcut' }

    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psExe = Join-Path ([Environment]::GetFolderPath([Environment+SpecialFolder]::System)) 'WindowsPowerShell\v1.0\powershell.exe'
    if (-not (Test-Path -LiteralPath $psExe)) { $psExe = 'powershell.exe' }
    $psi.FileName = $psExe
    $quotedArgs = @()
    foreach ($a in $argList) {
        if ($a -match '\s' -and -not ($a.StartsWith('"') -and $a.EndsWith('"'))) {
            $quotedArgs += ('"' + $a.Replace('"', '\"') + '"')
        } else {
            $quotedArgs += $a
        }
    }
    $psi.Arguments = ($quotedArgs -join ' ')
    $psi.UseShellExecute = $false
    $psi.CreateNoWindow = $true
    $psi.WindowStyle = [System.Diagnostics.ProcessWindowStyle]::Hidden

    $proc = [System.Diagnostics.Process]::Start($psi)
    if ($null -eq $proc) {
        throw "无法启动 PowerShell 安装进程。"
    }
    $proc.WaitForExit()
    $exitCode = $proc.ExitCode
    $proc.Dispose()

    if ($useGui -and $exitCode -ne 0) {
        Show-SfxError "EdgeLite v4 安装返回错误码 $exitCode。`n可查看日志：%LOCALAPPDATA%\EdgeLite_v4\data\gateway.err.log" $true
    } elseif (-not $useGui -and $exitCode -ne 0) {
        Write-Host "[错误] EdgeLite v4 安装返回错误码 $exitCode。" -ForegroundColor Red
    }
} catch {
    $exitCode = 1
    Show-SfxError ("安装启动异常: " + $_.Exception.Message) $useGui
} finally {
    if ($tempDir -and (Test-Path -LiteralPath $tempDir)) {
        Remove-Item -LiteralPath $tempDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}

exit $exitCode
'@

    $b64Block = "@'`r`n" + $zipBase64Wrapped + "`r`n'@"
    $sfxContent = $sfxTemplate.Replace('__PAYLOAD_SHA256__', $zipSha256).Replace('__PAYLOAD_B64_BLOCK__', $b64Block)
    [System.IO.File]::WriteAllText($sfxPs1Path, $sfxContent, $utf8Bom)

    # ------------------------------------------------------------------
    # 3. Compile single-file native WinForms EdgeLite_v4_Setup.exe via csc.exe
    # ------------------------------------------------------------------
    if (-not (Test-Path -LiteralPath $cscPath)) {
        throw "Built-in .NET csc.exe not found at: $cscPath"
    }
    if (-not (Test-Path -LiteralPath $iconPath)) {
        throw "Required icon not found at: $iconPath"
    }

    $csPath = Join-Path $stageDir 'EdgeLiteSetup.cs'
    $csTemplate = @'
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.IO.Compression;
using System.Reflection;
using System.Security.Cryptography;
using System.Threading;
using System.Windows.Forms;

namespace EdgeLiteV4Setup
{
    static class Program
    {
        private const string EXPECTED_SHA256 = "__PAYLOAD_SHA256__";
        private const string RESOURCE_NAME = "payload.zip";

        [STAThread]
        static int Main(string[] args)
        {
            bool noTray = false;
            bool verifyOnly = false;
            bool skipBrowser = false;

            foreach (string raw in args)
            {
                string a = (raw ?? string.Empty).Trim().ToLowerInvariant();
                if (a == "-notray" || a == "--no-tray" || a == "/notray")
                    noTray = true;
                else if (a == "-verifyonly" || a == "--verify-only" || a == "/verifyonly")
                    verifyOnly = true;
                else if (a == "-skipbrowser" || a == "--skip-browser" || a == "/skipbrowser")
                    skipBrowser = true;
            }

            if (verifyOnly)
            {
                try
                {
                    byte[] data = ReadEmbeddedPayload();
                    string actual = ComputeSha256Hex(data);
                    return string.Equals(actual, EXPECTED_SHA256, StringComparison.OrdinalIgnoreCase) ? 0 : 2;
                }
                catch
                {
                    return 2;
                }
            }

            Application.EnableVisualStyles();
            Application.SetCompatibleTextRenderingDefault(false);

            using (var form = new SetupSplashForm(noTray, skipBrowser))
            {
                Application.Run(form);
                return form.ExitCode;
            }
        }

        internal static byte[] ReadEmbeddedPayload()
        {
            Assembly asm = Assembly.GetExecutingAssembly();
            using (Stream s = asm.GetManifestResourceStream(RESOURCE_NAME))
            {
                if (s == null)
                    throw new InvalidOperationException("内嵌安装负载缺失 (" + RESOURCE_NAME + ")。");
                using (MemoryStream ms = new MemoryStream())
                {
                    s.CopyTo(ms);
                    return ms.ToArray();
                }
            }
        }

        internal static string ComputeSha256Hex(byte[] data)
        {
            using (SHA256 sha = SHA256.Create())
            {
                byte[] hash = sha.ComputeHash(data);
                char[] chars = new char[hash.Length * 2];
                const string hex = "0123456789abcdef";
                for (int i = 0; i < hash.Length; i++)
                {
                    chars[i * 2] = hex[hash[i] >> 4];
                    chars[i * 2 + 1] = hex[hash[i] & 0x0F];
                }
                return new string(chars);
            }
        }

        internal static string ExpectedSha256
        {
            get { return EXPECTED_SHA256; }
        }
    }

    sealed class SetupSplashForm : Form
    {
        private readonly bool _noTray;
        private readonly bool _skipBrowser;
        private readonly Label _lblStatus;
        private readonly System.Windows.Forms.Timer _animTimer;
        private readonly Image _brandIcon;
        private int _animPos = 0;
        public int ExitCode { get; private set; }
        private string _errorMessage;

        public SetupSplashForm(bool noTray, bool skipBrowser)
        {
            _noTray = noTray;
            _skipBrowser = skipBrowser;
            ExitCode = 0;

            FormBorderStyle = FormBorderStyle.None;
            StartPosition = FormStartPosition.CenterScreen;
            ShowInTaskbar = false;
            TopMost = true;
            DoubleBuffered = true;
            ClientSize = new Size(420, 148);
            BackColor = Color.FromArgb(240, 244, 249); // #F0F4F9

            try
            {
                Icon = Icon.ExtractAssociatedIcon(Application.ExecutablePath);
            }
            catch { }

            try
            {
                var asm = System.Reflection.Assembly.GetExecutingAssembly();
                using (var rs = asm.GetManifestResourceStream("edgelite.png"))
                {
                    if (rs != null)
                    {
                        using (var tmp = Image.FromStream(rs))
                        {
                            _brandIcon = new Bitmap(tmp);
                        }
                    }
                }
            }
            catch { }

            // Rounded outer window mask
            try
            {
                using (var gp = CreateRoundedRect(new Rectangle(0, 0, Width, Height), 20))
                {
                    Region = new Region(gp);
                }
            }
            catch { }

            Label lblTitle = new Label();
            lblTitle.Text = "正在安装 EdgeLite v4";
            lblTitle.Font = new Font("Microsoft YaHei UI", 13F, FontStyle.Bold);
            lblTitle.ForeColor = Color.FromArgb(31, 31, 31); // #1F1F1F
            lblTitle.BackColor = Color.White;
            lblTitle.AutoSize = true;
            lblTitle.Location = new Point(76, 36);
            Controls.Add(lblTitle);

            _lblStatus = new Label();
            _lblStatus.Text = "校验并配置本地服务，稍后自动打开面板";
            _lblStatus.Font = new Font("Microsoft YaHei UI", 9F, FontStyle.Regular);
            _lblStatus.ForeColor = Color.FromArgb(94, 94, 94); // #5E5E5E
            _lblStatus.BackColor = Color.White;
            _lblStatus.AutoSize = true;
            _lblStatus.Location = new Point(77, 66);
            Controls.Add(_lblStatus);

            _animTimer = new System.Windows.Forms.Timer();
            _animTimer.Interval = 24;
            _animTimer.Tick += delegate
            {
                _animPos = (_animPos + 4) % 440;
                Invalidate(new Rectangle(24, 104, Width - 48, 12));
            };

            Paint += delegate(object sender, PaintEventArgs e)
            {
                e.Graphics.SmoothingMode = System.Drawing.Drawing2D.SmoothingMode.AntiAlias;
                Rectangle cardRect = new Rectangle(8, 8, Width - 17, Height - 17);
                using (var cardPath = CreateRoundedRect(cardRect, 16))
                using (var cardBrush = new SolidBrush(Color.White))
                using (var borderPen = new Pen(Color.FromArgb(220, 227, 236), 1F)) // #DCE3EC
                {
                    e.Graphics.FillPath(cardBrush, cardPath);
                    e.Graphics.DrawPath(borderPen, cardPath);
                }

                // Crisp EdgeLite mark
                Rectangle markRect = new Rectangle(28, 38, 36, 36);
                if (_brandIcon != null)
                {
                    var prevInterp = e.Graphics.InterpolationMode;
                    e.Graphics.InterpolationMode = System.Drawing.Drawing2D.InterpolationMode.HighQualityBicubic;
                    e.Graphics.DrawImage(_brandIcon, markRect);
                    e.Graphics.InterpolationMode = prevInterp;
                }
                else
                {
                    using (var markPath = CreateRoundedRect(markRect, 10))
                    using (var markBrush = new SolidBrush(Color.FromArgb(11, 87, 208))) // #0B57D0
                    {
                        e.Graphics.FillPath(markBrush, markPath);
                    }
                    using (var pen = new Pen(Color.White, 1.8F))
                    {
                        PointF[] diamond = new PointF[] {
                            new PointF(38, 56), new PointF(46, 48),
                            new PointF(54, 56), new PointF(46, 64)
                        };
                        e.Graphics.DrawPolygon(pen, diamond);
                    }
                    using (var whiteBrush = new SolidBrush(Color.White))
                    using (var softBrush = new SolidBrush(Color.FromArgb(211, 227, 253)))
                    {
                        e.Graphics.FillEllipse(whiteBrush, 35.5F, 53.5F, 5F, 5F);
                        e.Graphics.FillEllipse(whiteBrush, 51.5F, 53.5F, 5F, 5F);
                        e.Graphics.FillEllipse(softBrush, 44F, 46F, 4F, 4F);
                        e.Graphics.FillEllipse(softBrush, 44F, 62F, 4F, 4F);
                    }
                }

                // Thin #0B57D0 smooth indeterminate progress bar
                int barX = 28;
                int barY = 108;
                int barW = Width - 56;
                int barH = 4;
                using (var trackPath = CreateRoundedRect(new Rectangle(barX, barY, barW, barH), 2))
                using (var trackBrush = new SolidBrush(Color.FromArgb(233, 238, 246))) // #E9EEF6
                {
                    e.Graphics.FillPath(trackBrush, trackPath);
                }
                int segW = 96;
                int segX = barX + _animPos - segW;
                int drawX = Math.Max(barX, segX);
                int drawR = Math.Min(barX + barW, segX + segW);
                if (drawR > drawX)
                {
                    using (var segPath = CreateRoundedRect(new Rectangle(drawX, barY, drawR - drawX, barH), 2))
                    using (var segBrush = new SolidBrush(Color.FromArgb(11, 87, 208))) // #0B57D0
                    {
                        e.Graphics.FillPath(segBrush, segPath);
                    }
                }
            };

            Shown += delegate
            {
                _animTimer.Start();
                Thread worker = new Thread(RunInstall);
                worker.IsBackground = true;
                worker.Start();
            };

            FormClosing += delegate
            {
                try { _animTimer.Stop(); _animTimer.Dispose(); } catch { }
            };
        }

        private static System.Drawing.Drawing2D.GraphicsPath CreateRoundedRect(Rectangle bounds, int radius)
        {
            int d = radius * 2;
            var path = new System.Drawing.Drawing2D.GraphicsPath();
            path.AddArc(bounds.X, bounds.Y, d, d, 180, 90);
            path.AddArc(bounds.Right - d, bounds.Y, d, d, 270, 90);
            path.AddArc(bounds.Right - d, bounds.Bottom - d, d, d, 0, 90);
            path.AddArc(bounds.X, bounds.Bottom - d, d, d, 90, 90);
            path.CloseFigure();
            return path;
        }

        private void UpdateStatus(string text)
        {
            if (IsDisposed) return;
            try
            {
                BeginInvoke((MethodInvoker)delegate
                {
                    if (!IsDisposed) _lblStatus.Text = text;
                });
            }
            catch { }
        }

        private void RunInstall()
        {
            string tempDir = null;
            try
            {
                UpdateStatus("正在校验安装包完整性...");
                byte[] payload = Program.ReadEmbeddedPayload();
                string actualSha = Program.ComputeSha256Hex(payload);
                if (!string.Equals(actualSha, Program.ExpectedSha256, StringComparison.OrdinalIgnoreCase))
                {
                    ExitCode = 2;
                    _errorMessage = "内嵌安装包 SHA-256 校验失败，已中止安装。\n期望: "
                        + Program.ExpectedSha256 + "\n实际: " + actualSha;
                    return;
                }

                UpdateStatus("正在解压临时安装文件...");
                tempDir = Path.Combine(Path.GetTempPath(), "EdgeLite_v4_setup_" + Guid.NewGuid().ToString("N"));
                Directory.CreateDirectory(tempDir);

                string zipPath = Path.Combine(tempDir, "payload.zip");
                string extractDir = Path.Combine(tempDir, "extracted");
                File.WriteAllBytes(zipPath, payload);
                ZipFile.ExtractToDirectory(zipPath, extractDir);

                string installScript = Path.Combine(extractDir, "install.ps1");
                if (!File.Exists(installScript))
                {
                    ExitCode = 1;
                    _errorMessage = "解压后的安装包缺少 install.ps1。";
                    return;
                }

                UpdateStatus("正在安装 EdgeLite v4...");
                List<string> psArgs = new List<string>();
                psArgs.Add("-NoProfile");
                psArgs.Add("-ExecutionPolicy Bypass");
                psArgs.Add("-WindowStyle Hidden");
                psArgs.Add("-NonInteractive");
                psArgs.Add("-File \"" + installScript + "\"");
                psArgs.Add("-Gui");
                if (_noTray) psArgs.Add("-NoTray");
                if (_skipBrowser) psArgs.Add("-SkipBrowser");

                ProcessStartInfo psi = new ProcessStartInfo();
                psi.FileName = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), @"WindowsPowerShell\v1.0\powershell.exe");
                if (!File.Exists(psi.FileName)) psi.FileName = "powershell.exe";
                psi.Arguments = string.Join(" ", psArgs.ToArray());
                psi.UseShellExecute = false;
                psi.CreateNoWindow = true;
                psi.WindowStyle = ProcessWindowStyle.Hidden;

                using (Process proc = Process.Start(psi))
                {
                    if (proc == null)
                    {
                        ExitCode = 1;
                        _errorMessage = "无法启动 PowerShell 安装进程。";
                        return;
                    }
                    proc.WaitForExit();
                    ExitCode = proc.ExitCode;
                }

                if (ExitCode != 0)
                {
                    _errorMessage = "安装未完成（退出码: " + ExitCode + "）。\n可查看日志：%LOCALAPPDATA%\\EdgeLite_v4\\data\\gateway.err.log";
                }
            }
            catch (Exception ex)
            {
                ExitCode = 1;
                _errorMessage = "安装过程发生异常：\n" + ex.Message;
            }
            finally
            {
                if (!string.IsNullOrEmpty(tempDir) && Directory.Exists(tempDir))
                {
                    try { Directory.Delete(tempDir, true); } catch { }
                }

                if (!IsDisposed)
                {
                    try
                    {
                        BeginInvoke((MethodInvoker)delegate
                        {
                            Hide();
                            if (ExitCode != 0 && !string.IsNullOrEmpty(_errorMessage))
                            {
                                MessageBox.Show(
                                    _errorMessage,
                                    "EdgeLite v4 安装失败",
                                    MessageBoxButtons.OK,
                                    MessageBoxIcon.Error
                                );
                            }
                            Close();
                        });
                    }
                    catch { }
                }
            }
        }
    }
}
'@

    $csContent = $csTemplate.Replace('__PAYLOAD_SHA256__', $zipSha256)
    [System.IO.File]::WriteAllText($csPath, $csContent, $utf8Bom)

    if (Test-Path -LiteralPath $setupExePath) {
        Remove-Item -LiteralPath $setupExePath -Force
    }

    $cscArgs = @(
        '/nologo',
        '/target:winexe',
        '/optimize+',
        "/win32icon:$iconPath",
        "/resource:$zipPath,payload.zip",
        "/resource:$pngPath,edgelite.png",
        "/out:$setupExePath",
        '/r:System.dll',
        '/r:System.Drawing.dll',
        '/r:System.Windows.Forms.dll',
        '/r:System.IO.Compression.dll',
        '/r:System.IO.Compression.FileSystem.dll',
        $csPath
    )
    $cscOut = & $cscPath @cscArgs 2>&1
    if ($LASTEXITCODE -ne 0) {
        throw "csc.exe compilation failed (exit $LASTEXITCODE): $($cscOut -join "`n")"
    }

    # ------------------------------------------------------------------
    # 4. Report artifacts
    # ------------------------------------------------------------------
    Write-Host "FORBIDDEN_COUNT: 0"
    Write-Host "MANIFEST_FILE_COUNT: $($manifestFiles.Count)"
    foreach ($artifact in @($zipPath, $sfxPs1Path, $setupExePath)) {
        $fi = Get-Item -LiteralPath $artifact
        $h = (Get-FileHash -LiteralPath $artifact -Algorithm SHA256).Hash.ToLowerInvariant()
        Write-Host "ARTIFACT: $($fi.Name) | SIZE=$($fi.Length) | SHA256=$h"
    }

    if ($CopyToDesktop) {
        if (-not (Test-Path -LiteralPath $DesktopDir)) {
            throw "Desktop directory not found: $DesktopDir"
        }
        Copy-Item -LiteralPath $setupExePath -Destination (Join-Path $DesktopDir 'EdgeLite_v4_Setup.exe') -Force
        # Keep Install_EdgeLite_v4.ps1 inside dist\ only; remove leftover generic PS1 / ZIP clutter from Desktop.
        foreach ($staleName in @('Install_EdgeLite_v4.ps1', 'EdgeLite_v4_Installer.zip')) {
            $stalePath = Join-Path $DesktopDir $staleName
            if (Test-Path -LiteralPath $stalePath) {
                Remove-Item -LiteralPath $stalePath -Force
                Write-Host "REMOVED_STALE_DESKTOP_FILE: $stalePath"
            }
        }
        Write-Host "COPIED_TO_DESKTOP: $DesktopDir"
    }
} finally {
    if (Test-Path -LiteralPath $stageDir) {
        Remove-Item -LiteralPath $stageDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}

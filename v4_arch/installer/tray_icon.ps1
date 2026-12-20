<#
.SYNOPSIS
    EdgeLite v4 最小零依赖系统托盘占位器（仅使用 Windows 内置 System.Windows.Forms + System.Drawing）。
    可通过 -NoTray 完全禁用，也可未来无缝替换为 Rust/Go/Tauri 托盘实现。
#>
[CmdletBinding()]
param(
    [string]$InstallRoot = "$env:LOCALAPPDATA\EdgeLite_v4",
    [int]$Port = 18090
)

$ErrorActionPreference = 'SilentlyContinue'
Add-Type -AssemblyName System.Windows.Forms | Out-Null
Add-Type -AssemblyName System.Drawing | Out-Null

$InstallRoot = [System.IO.Path]::GetFullPath($InstallRoot).TrimEnd('\')
$appDir      = Join-Path $InstallRoot 'app'
$dataDir     = Join-Path $InstallRoot 'data'
$pidFile     = Join-Path $dataDir 'tray.pid'
$runtimePath = Join-Path $dataDir 'runtime.json'
$openVbs     = Join-Path $appDir 'open_panel.vbs'
$stopPs1     = Join-Path $appDir 'stop_gateway.ps1'
$uninstVbs   = Join-Path $InstallRoot 'Uninstall_EdgeLite_v4.vbs'

New-Item -ItemType Directory -Path $dataDir -Force | Out-Null

# 仅保留单个归属当前安装目录的托盘进程（清理旧 PID）
try {
    if (Test-Path -LiteralPath $pidFile) {
        $oldPid = [int]((Get-Content -LiteralPath $pidFile -Raw -Encoding UTF8).Trim())
        if ($oldPid -and $oldPid -ne $PID) {
            $cim = Get-CimInstance Win32_Process -Filter "ProcessId = $oldPid" -ErrorAction SilentlyContinue
            if ($cim -and $cim.CommandLine -like '*tray_icon.ps1*' -and $cim.CommandLine -like "*$InstallRoot*") {
                Stop-Process -Id $oldPid -Force -ErrorAction SilentlyContinue
            }
        }
    }
} catch {}

[System.IO.File]::WriteAllText($pidFile, "$PID`n", (New-Object System.Text.UTF8Encoding($false)))

$baseIconPath = Join-Path $appDir 'assets\edgelite.png'
if (-not (Test-Path -LiteralPath $baseIconPath)) {
    $baseIconPath = Join-Path $appDir 'v4_arch\assets\edgelite.png'
}
$cachedBaseBmp = $null
if (Test-Path -LiteralPath $baseIconPath) {
    try {
        $tmpImg = [System.Drawing.Image]::FromFile($baseIconPath)
        $cachedBaseBmp = New-Object System.Drawing.Bitmap $tmpImg
        $tmpImg.Dispose()
    } catch {
        $cachedBaseBmp = $null
    }
}

function New-StatusDotIcon([System.Drawing.Color]$DotColor) {
    $size = 32
    $bmp = New-Object System.Drawing.Bitmap $size, $size
    $g = [System.Drawing.Graphics]::FromImage($bmp)
    $g.SmoothingMode = [System.Drawing.Drawing2D.SmoothingMode]::AntiAlias
    $g.InterpolationMode = [System.Drawing.Drawing2D.InterpolationMode]::HighQualityBicubic
    $g.PixelOffsetMode = [System.Drawing.Drawing2D.PixelOffsetMode]::HighQuality
    $g.Clear([System.Drawing.Color]::Transparent)

    if ($cachedBaseBmp) {
        $g.DrawImage($cachedBaseBmp, 0, 0, $size, $size)
        # Tiny corner status dot (bottom-right) with dark obsidian halo for legibility
        $dotSize = 11
        $dotX = $size - $dotSize - 1
        $dotY = $size - $dotSize - 1
        $haloBrush = New-Object System.Drawing.SolidBrush ([System.Drawing.Color]::FromArgb(245, 16, 20, 28))
        $g.FillEllipse($haloBrush, ($dotX - 2), ($dotY - 2), ($dotSize + 4), ($dotSize + 4))
        $dotBrush = New-Object System.Drawing.SolidBrush $DotColor
        $g.FillEllipse($dotBrush, $dotX, $dotY, $dotSize, $dotSize)
        $haloBrush.Dispose()
        $dotBrush.Dispose()
    } else {
        $bgBrush = New-Object System.Drawing.SolidBrush ([System.Drawing.Color]::FromArgb(255, 15, 118, 110))
        $g.FillEllipse($bgBrush, 2, 2, 28, 28)
        $ringPen = New-Object System.Drawing.Pen ([System.Drawing.Color]::White), 3.0
        $g.DrawEllipse($ringPen, 6, 6, 20, 20)
        $dotBrush = New-Object System.Drawing.SolidBrush $DotColor
        $g.FillEllipse($dotBrush, 8, 8, 16, 16)
        $bgBrush.Dispose()
        $ringPen.Dispose()
        $dotBrush.Dispose()
    }

    $g.Dispose()
    $hIcon = $bmp.GetHicon()
    $icon = [System.Drawing.Icon]::FromHandle($hIcon)
    return [pscustomobject]@{ Icon = $icon; Bitmap = $bmp; Handle = $hIcon }
}

$iconGreen = New-StatusDotIcon ([System.Drawing.Color]::FromArgb(255, 34, 197, 94))
$iconAmber = New-StatusDotIcon ([System.Drawing.Color]::FromArgb(255, 234, 179, 8))
$iconRed   = New-StatusDotIcon ([System.Drawing.Color]::FromArgb(255, 239, 68, 68))
if ($cachedBaseBmp) {
    try { $cachedBaseBmp.Dispose() } catch {}
    $cachedBaseBmp = $null
}

$tray = New-Object System.Windows.Forms.NotifyIcon
$tray.Icon = $iconAmber.Icon
$tray.Text = 'EdgeLite v4 — 运行中'
$tray.Visible = $true

function Get-HealthUrl {
    if (Test-Path -LiteralPath $runtimePath) {
        try {
            $rt = Get-Content -LiteralPath $runtimePath -Raw -Encoding UTF8 | ConvertFrom-Json
            if ($rt -and $rt.health_url) { return [string]$rt.health_url }
        } catch {}
    }
    return "http://127.0.0.1:$Port/health"
}

function Update-TrayStatus {
    $url = Get-HealthUrl
    try {
        $resp = Invoke-RestMethod -Uri $url -TimeoutSec 2 -ErrorAction Stop
        if ($resp -and $resp.status -eq 'ok') {
            if ($tray.Icon -ne $iconGreen.Icon) { $tray.Icon = $iconGreen.Icon }
            $tray.Text = 'EdgeLite v4 — 运行中'
            return
        }
        if ($tray.Icon -ne $iconAmber.Icon) { $tray.Icon = $iconAmber.Icon }
        $tray.Text = 'EdgeLite v4 — 运行中'
    } catch {
        if ($tray.Icon -ne $iconRed.Icon) { $tray.Icon = $iconRed.Icon }
        $tray.Text = 'EdgeLite v4 — 运行中'
    }
}

function Open-Panel {
    if (Test-Path -LiteralPath $openVbs) {
        Start-Process -FilePath (Join-Path $env:SystemRoot 'System32\wscript.exe') -ArgumentList ('"' + $openVbs + '"') | Out-Null
    }
}

function Stop-GatewayOnly {
    if (Test-Path -LiteralPath $stopPs1) {
        & powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -WindowStyle Hidden -File $stopPs1 | Out-Null
    }
}

function Find-PythonExe {
    foreach ($name in @('python', 'py', 'python3')) {
        $cmd = Get-Command $name -ErrorAction SilentlyContinue
        if ($cmd) { return $cmd.Source }
    }
    return $null
}

$menu = New-Object System.Windows.Forms.ContextMenuStrip

$miOpen = New-Object System.Windows.Forms.ToolStripMenuItem '打开状态面板'
$miOpen.Add_Click({ Open-Panel })
[void]$menu.Items.Add($miOpen)

$miRestart = New-Object System.Windows.Forms.ToolStripMenuItem '重启服务'
$miRestart.Add_Click({
    Stop-GatewayOnly
    Start-Sleep -Milliseconds 400
    $pyExe = Find-PythonExe
    $runner = Join-Path $appDir 'run_gateway.py'
    $logOut = Join-Path $dataDir 'gateway.log'
    $logErr = Join-Path $dataDir 'gateway.err.log'
    if ($pyExe -and (Test-Path -LiteralPath $runner)) {
        Start-Process -FilePath $pyExe -ArgumentList @($runner, '--data-dir', $dataDir, '--port', "$Port") -WorkingDirectory $appDir -WindowStyle Hidden -RedirectStandardOutput $logOut -RedirectStandardError $logErr | Out-Null
    }
    $tray.Icon = $iconAmber.Icon
})
[void]$menu.Items.Add($miRestart)

$miStop = New-Object System.Windows.Forms.ToolStripMenuItem '停止后台'
$miStop.Add_Click({
    Stop-GatewayOnly
    $tray.Icon = $iconRed.Icon
})
[void]$menu.Items.Add($miStop)

[void]$menu.Items.Add((New-Object System.Windows.Forms.ToolStripSeparator))

$miUninstall = New-Object System.Windows.Forms.ToolStripMenuItem '卸载 EdgeLite v4'
$miUninstall.Add_Click({
    if (Test-Path -LiteralPath $uninstVbs) {
        Start-Process -FilePath (Join-Path $env:SystemRoot 'System32\wscript.exe') -ArgumentList ('"' + $uninstVbs + '"') | Out-Null
    }
    [System.Windows.Forms.Application]::Exit()
})
[void]$menu.Items.Add($miUninstall)

$tray.ContextMenuStrip = $menu
$tray.Add_DoubleClick({ Open-Panel })

$timer = New-Object System.Windows.Forms.Timer
$timer.Interval = 5000
$timer.Add_Tick({ Update-TrayStatus })

Update-TrayStatus
$timer.Start()

try {
    [System.Windows.Forms.Application]::Run()
} finally {
    $timer.Stop()
    $timer.Dispose()
    $tray.Visible = $false
    $tray.Dispose()
    foreach ($ic in @($iconGreen, $iconAmber, $iconRed)) {
        try { $ic.Icon.Dispose() } catch {}
        try { $ic.Bitmap.Dispose() } catch {}
    }
    try {
        if (Test-Path -LiteralPath $pidFile) {
            $cur = (Get-Content -LiteralPath $pidFile -Raw -Encoding UTF8).Trim()
            if ($cur -eq "$PID") { Remove-Item -LiteralPath $pidFile -Force -ErrorAction SilentlyContinue }
        }
    } catch {}
}

<#
.SYNOPSIS
    EdgeLite v4 安全卸载脚本（支持 GUI 无黑框轨与 CLI 可审计轨，绝不影响 v3 服务）。
#>
[CmdletBinding()]
param(
    [string]$InstallRoot = "$env:LOCALAPPDATA\EdgeLite_v4",
    [switch]$Gui,
    [switch]$SkipRegistry,
    [switch]$PurgeData,
    [switch]$KeepData
)

$ErrorActionPreference = 'Stop'
try { [Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false) } catch {}

$UninstallKeyPath = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\EdgeLite_v4'

function Write-Step([string]$Msg) {
    if (-not $Gui) { Write-Host "[EdgeLite v4 卸载] $Msg" -ForegroundColor Cyan }
}

function Write-Ok([string]$Msg) {
    if (-not $Gui) { Write-Host "[OK] $Msg" -ForegroundColor Green }
}

try {
    $InstallRoot = [System.IO.Path]::GetFullPath($InstallRoot).TrimEnd('\')
    $appDir  = Join-Path $InstallRoot 'app'
    $dataDir = Join-Path $InstallRoot 'data'
    $runtimePath = Join-Path $dataDir 'runtime.json'

    # 1) 在 GUI 模式下先通过原生 MessageBox 询问保留或清空数据（绝不使用 Read-Host）
    $doPurge = $false
    if ($PurgeData) {
        $doPurge = $true
    } elseif ($KeepData) {
        $doPurge = $false
    } elseif ($Gui -and (Test-Path -LiteralPath $dataDir)) {
        Add-Type -AssemblyName System.Windows.Forms | Out-Null
        $res = [System.Windows.Forms.MessageBox]::Show(
            "即将卸载 EdgeLite v4（不会影响任何现有 v3 服务）。`n`n是否同时删除本机数据目录（含随机口令、序号与日志）？`n`n选[是]：彻底清空`n选[否]：保留数据以便重装`n选[取消]：放弃卸载",
            'EdgeLite v4 卸载确认',
            [System.Windows.Forms.MessageBoxButtons]::YesNoCancel,
            [System.Windows.Forms.MessageBoxIcon]::Question
        )
        if ($res -eq [System.Windows.Forms.DialogResult]::Cancel) { exit 0 }
        $doPurge = ($res -eq [System.Windows.Forms.DialogResult]::Yes)
    }

    # 2) 仅停止归属于 $InstallRoot 的 v4 托盘进程与后台进程
    $trayPidFile = Join-Path $dataDir 'tray.pid'
    $trayPids = New-Object System.Collections.Generic.HashSet[int]
    if (Test-Path -LiteralPath $trayPidFile) {
        try {
            $rawTrayPid = (Get-Content -LiteralPath $trayPidFile -Raw -Encoding UTF8).Trim()
            if ($rawTrayPid) { $null = $trayPids.Add([int]$rawTrayPid) }
        } catch {}
    }
    try {
        $psProcs = Get-CimInstance Win32_Process -Filter "Name LIKE 'powershell%'" -ErrorAction SilentlyContinue
        foreach ($p in $psProcs) {
            if ($p.CommandLine -and $p.CommandLine -like '*tray_icon.ps1*' -and $p.CommandLine -like "*$InstallRoot*") {
                $null = $trayPids.Add([int]$p.ProcessId)
            }
        }
    } catch {}
    foreach ($tpid in $trayPids) {
        try {
            $cim = Get-CimInstance Win32_Process -Filter "ProcessId = $tpid" -ErrorAction SilentlyContinue
            if ($cim -and $cim.CommandLine -and $cim.CommandLine -like '*tray_icon.ps1*' -and $cim.CommandLine -like "*$InstallRoot*") {
                Write-Step "停止 EdgeLite v4 托盘进程 (PID $tpid)..."
                Stop-Process -Id $tpid -Force -ErrorAction SilentlyContinue
                for ($i = 0; $i -lt 15; $i++) {
                    Start-Sleep -Milliseconds 100
                    if (-not (Get-Process -Id $tpid -ErrorAction SilentlyContinue)) { break }
                }
                Write-Ok "已停止托盘 PID $tpid"
            }
        } catch {}
    }
    if (Test-Path -LiteralPath $trayPidFile) {
        Remove-Item -LiteralPath $trayPidFile -Force -ErrorAction SilentlyContinue
    }

    $ownedPort = $null
    $pidsToStop = New-Object System.Collections.Generic.HashSet[int]
    if (Test-Path -LiteralPath $runtimePath) {
        try {
            $rt = Get-Content -LiteralPath $runtimePath -Raw -Encoding UTF8 | ConvertFrom-Json
            if ($rt -and $rt.pid) { $null = $pidsToStop.Add([int]$rt.pid) }
            if ($rt -and $rt.port) { $ownedPort = [int]$rt.port }
        } catch {}
    }

    try {
        $procs = Get-CimInstance Win32_Process -Filter "Name LIKE 'python%'" -ErrorAction SilentlyContinue
        foreach ($p in $procs) {
            if (-not $p.CommandLine) { continue }
            if ($p.CommandLine -like "*run_gateway.py*" -and $p.CommandLine -like "*$InstallRoot*") {
                $null = $pidsToStop.Add([int]$p.ProcessId)
            }
        }
    } catch {}

    foreach ($procId in $pidsToStop) {
        try {
            $cim = Get-CimInstance Win32_Process -Filter "ProcessId = $procId" -ErrorAction SilentlyContinue
            if (-not $cim) { continue }
            if ($cim.CommandLine -and $cim.CommandLine -like "*run_gateway.py*" -and $cim.CommandLine -like "*$InstallRoot*") {
                Write-Step "停止 EdgeLite v4 进程 (PID $procId)..."
                Stop-Process -Id $procId -Force -ErrorAction SilentlyContinue
                for ($i = 0; $i -lt 20; $i++) {
                    Start-Sleep -Milliseconds 150
                    if (-not (Get-Process -Id $procId -ErrorAction SilentlyContinue)) { break }
                }
                Write-Ok "已停止 PID $procId"
            }
        } catch {}
    }

    # 校验端口释放
    if ($ownedPort) {
        for ($i = 0; $i -lt 15; $i++) {
            $conn = Get-NetTCPConnection -LocalPort $ownedPort -State Listen -ErrorAction SilentlyContinue
            if (-not $conn) { break }
            Start-Sleep -Milliseconds 150
        }
    }

    # 3) 删除桌面快捷方式（.lnk 与旧版 .cmd）
    $desktop = [Environment]::GetFolderPath('Desktop')
    if ($desktop -and (Test-Path -LiteralPath $desktop)) {
        $lnkPath = Join-Path $desktop 'EdgeLite v4 状态面板.lnk'
        if (Test-Path -LiteralPath $lnkPath) {
            try {
                $wsh = New-Object -ComObject WScript.Shell
                $sc = $wsh.CreateShortcut($lnkPath)
                if ($sc.Arguments -like "*$appDir*" -or $sc.WorkingDirectory -like "$InstallRoot*") {
                    Remove-Item -LiteralPath $lnkPath -Force -ErrorAction SilentlyContinue
                    Write-Ok "已移除桌面快捷方式: $lnkPath"
                }
            } catch {}
        }
        $legacyCmd = Join-Path $desktop 'EdgeLite v4 启动状态面板.cmd'
        if (Test-Path -LiteralPath $legacyCmd) {
            $txt = Get-Content -LiteralPath $legacyCmd -Raw -Encoding UTF8 -ErrorAction SilentlyContinue
            if ($txt -and $txt -like "*$appDir*") {
                Remove-Item -LiteralPath $legacyCmd -Force -ErrorAction SilentlyContinue
                Write-Ok "已移除旧版桌面启动器: $legacyCmd"
            }
        }
    }

    # 4) 删除 HKCU 卸载注册表项
    if (-not $SkipRegistry) {
        if (Test-Path $UninstallKeyPath) {
            Remove-Item -Path $UninstallKeyPath -Recurse -Force -ErrorAction SilentlyContinue
            Write-Ok "已移除卸载注册表项: $UninstallKeyPath"
        }
    } else {
        Write-Ok "已跳过 HKCU 卸载注册表项删除 (-SkipRegistry)。"
    }

    # 5) 删除 app\ 目录
    if (Test-Path -LiteralPath $appDir) {
        Write-Step "删除程序目录: $appDir"
        Remove-Item -LiteralPath $appDir -Recurse -Force
        Write-Ok "程序目录已删除。"
    }

    # 6) 根据决策删除或保留 data\
    if ($doPurge) {
        if (Test-Path -LiteralPath $dataDir) {
            Write-Step "删除数据目录: $dataDir"
            Remove-Item -LiteralPath $dataDir -Recurse -Force
            Write-Ok "数据目录已清空。"
        }
        foreach ($uf in @('uninstall.ps1', 'Uninstall_EdgeLite_v4.vbs', '卸载.cmd')) {
            $fp = Join-Path $InstallRoot $uf
            if (Test-Path -LiteralPath $fp) {
                Remove-Item -LiteralPath $fp -Force -ErrorAction SilentlyContinue
            }
        }
        if (Test-Path -LiteralPath $InstallRoot) {
            $left = Get-ChildItem -LiteralPath $InstallRoot -Force -ErrorAction SilentlyContinue
            if (-not $left) {
                Remove-Item -LiteralPath $InstallRoot -Force -ErrorAction SilentlyContinue
                Write-Ok "已完全移除安装根目录: $InstallRoot"
            }
        }
    } else {
        Write-Ok "已保留数据目录: $dataDir"
    }

    Write-Ok "卸载完成。未影响任何现有 v3 服务。"
    exit 0
} catch {
    if ($Gui) {
        try {
            Add-Type -AssemblyName System.Windows.Forms | Out-Null
            [System.Windows.Forms.MessageBox]::Show(
                "卸载过程中出现错误：$($_.Exception.Message)",
                'EdgeLite v4 卸载失败',
                [System.Windows.Forms.MessageBoxButtons]::OK,
                [System.Windows.Forms.MessageBoxIcon]::Error
            ) | Out-Null
        } catch {}
    } else {
        Write-Host "[错误] $($_.Exception.Message)" -ForegroundColor Red
    }
    exit 1
}

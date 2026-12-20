<#
.SYNOPSIS
    EdgeLite v4 独立、幂等、零黑框安装脚本（支持 GUI 双击轨与 CLI 可审计轨）。
#>
[CmdletBinding()]
param(
    [string]$InstallRoot = "$env:LOCALAPPDATA\EdgeLite_v4",
    [int]$Port = 18090,
    [switch]$Gui,
    [switch]$SkipDesktopShortcut,
    [switch]$SkipBrowser,
    [switch]$SkipRegistry,
    [switch]$NoStart,
    [switch]$NoTray
)

$ErrorActionPreference = 'Stop'
$env:PYTHONUTF8 = '1'
$env:PYTHONIOENCODING = 'utf-8'
try { [Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false) } catch {}

$UninstallKeyPath = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\EdgeLite_v4'
$AppVersion = '4.1.0'

function Show-GuiError([string]$Title, [string]$Message) {
    if (-not $Gui) { return }
    try {
        Add-Type -AssemblyName System.Windows.Forms | Out-Null
        [System.Windows.Forms.MessageBox]::Show(
            $Message,
            $Title,
            [System.Windows.Forms.MessageBoxButtons]::OK,
            [System.Windows.Forms.MessageBoxIcon]::Error
        ) | Out-Null
    } catch {}
}

function Fail-Install([string]$Message, [int]$Code = 1) {
    if (-not $Gui) {
        Write-Host "[错误] $Message" -ForegroundColor Red
    } else {
        Show-GuiError 'EdgeLite v4 安装失败' $Message
    }
    exit $Code
}

function Write-Step([string]$Msg) {
    if (-not $Gui) { Write-Host "[EdgeLite v4] $Msg" -ForegroundColor Cyan }
}

function Write-Ok([string]$Msg) {
    if (-not $Gui) { Write-Host "[OK] $Msg" -ForegroundColor Green }
}

function Write-WarnLine([string]$Msg) {
    if (-not $Gui) { Write-Host "[WARN] $Msg" -ForegroundColor Yellow }
}

function Find-Python310Plus {
    $candidates = @(
        @{ Exe = 'python'; Args = @() },
        @{ Exe = 'py';     Args = @('-3') },
        @{ Exe = 'python3'; Args = @() }
    )
    foreach ($c in $candidates) {
        $cmd = Get-Command $c.Exe -ErrorAction SilentlyContinue
        if (-not $cmd) { continue }
        try {
            $checkArgs = @() + $c.Args + @('-c', 'import sys; print(sys.executable); print(sys.version_info[0], sys.version_info[1], sys.version_info[2], sep=chr(46))')
            $out = & $cmd.Source @checkArgs 2>$null
            if ($LASTEXITCODE -ne 0 -or -not $out) { continue }
            $lines = @($out | ForEach-Object { $_.ToString().Trim() } | Where-Object { $_ -ne '' })
            if ($lines.Count -lt 2) { continue }
            $exePath = $lines[$lines.Count - 2]
            $verStr  = $lines[$lines.Count - 1]
            $ver = [version]$verStr
            if ($ver -ge [version]'3.10.0') {
                return [pscustomobject]@{
                    Executable = $exePath
                    Version    = $verStr
                }
            }
        } catch {
            continue
        }
    }
    return $null
}

function Stop-OwnedTrayInstance([string]$RootDir, [string]$DataDir) {
    $rootNorm = [System.IO.Path]::GetFullPath($RootDir).TrimEnd('\')
    $pidFile = Join-Path $DataDir 'tray.pid'
    $pidsToStop = New-Object System.Collections.Generic.HashSet[int]

    if (Test-Path -LiteralPath $pidFile) {
        try {
            $raw = (Get-Content -LiteralPath $pidFile -Raw -Encoding UTF8).Trim()
            if ($raw) { $null = $pidsToStop.Add([int]$raw) }
        } catch {}
    }

    try {
        $procs = Get-CimInstance Win32_Process -Filter "Name LIKE 'powershell%'" -ErrorAction SilentlyContinue
        foreach ($p in $procs) {
            if ($p.CommandLine -and $p.CommandLine -like '*tray_icon.ps1*' -and $p.CommandLine -like "*$rootNorm*") {
                $null = $pidsToStop.Add([int]$p.ProcessId)
            }
        }
    } catch {}

    foreach ($procId in $pidsToStop) {
        try {
            $cim = Get-CimInstance Win32_Process -Filter "ProcessId = $procId" -ErrorAction SilentlyContinue
            if ($cim -and $cim.CommandLine -and $cim.CommandLine -like '*tray_icon.ps1*' -and $cim.CommandLine -like "*$rootNorm*") {
                Write-Step "停止旧的 EdgeLite v4 托盘进程 (PID $procId)..."
                Stop-Process -Id $procId -Force -ErrorAction SilentlyContinue
                for ($i = 0; $i -lt 15; $i++) {
                    Start-Sleep -Milliseconds 100
                    if (-not (Get-Process -Id $procId -ErrorAction SilentlyContinue)) { break }
                }
            }
        } catch {}
    }

    if (Test-Path -LiteralPath $pidFile) {
        Remove-Item -LiteralPath $pidFile -Force -ErrorAction SilentlyContinue
    }
}

function Stop-OwnedV4Instance([string]$RootDir, [string]$DataDir) {
    $rootNorm = [System.IO.Path]::GetFullPath($RootDir).TrimEnd('\')
    $runtimePath = Join-Path $DataDir 'runtime.json'
    $pidsToStop = New-Object System.Collections.Generic.HashSet[int]

    if (Test-Path -LiteralPath $runtimePath) {
        try {
            $rt = Get-Content -LiteralPath $runtimePath -Raw -Encoding UTF8 | ConvertFrom-Json
            if ($rt -and $rt.pid) {
                $null = $pidsToStop.Add([int]$rt.pid)
            }
        } catch {}
    }

    try {
        $procs = Get-CimInstance Win32_Process -Filter "Name LIKE 'python%'" -ErrorAction SilentlyContinue
        foreach ($p in $procs) {
            if (-not $p.CommandLine) { continue }
            if ($p.CommandLine -like "*run_gateway.py*" -and $p.CommandLine -like "*$rootNorm*") {
                $null = $pidsToStop.Add([int]$p.ProcessId)
            }
        }
    } catch {}

    foreach ($procId in $pidsToStop) {
        try {
            $cim = Get-CimInstance Win32_Process -Filter "ProcessId = $procId" -ErrorAction SilentlyContinue
            if (-not $cim) { continue }
            if ($cim.CommandLine -and $cim.CommandLine -like "*run_gateway.py*" -and $cim.CommandLine -like "*$rootNorm*") {
                Write-Step "停止旧的 EdgeLite v4 实例 (PID $procId)..."
                Stop-Process -Id $procId -Force -ErrorAction SilentlyContinue
                for ($i = 0; $i -lt 20; $i++) {
                    Start-Sleep -Milliseconds 150
                    if (-not (Get-Process -Id $procId -ErrorAction SilentlyContinue)) { break }
                }
            }
        } catch {}
    }
}

function Get-DirectorySizeKB([string]$DirPath) {
    try {
        $sum = (Get-ChildItem -LiteralPath $DirPath -Recurse -File -ErrorAction SilentlyContinue | Measure-Object -Property Length -Sum).Sum
        if (-not $sum) { return 0 }
        return [int][Math]::Ceiling($sum / 1024.0)
    } catch {
        return 0
    }
}

function Find-BrowserExe([string[]]$Candidates) {
    foreach ($p in $Candidates) {
        if ($p -and (Test-Path -LiteralPath $p)) {
            return $p
        }
    }
    return $null
}

function Get-FileShortHash([string]$FilePath) {
    if (-not (Test-Path -LiteralPath $FilePath)) { return '00000000' }
    try {
        $h = (Get-FileHash -LiteralPath $FilePath -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($h.Length -ge 8) { return $h.Substring(0, 8) }
        return $h
    } catch {
        return '00000000'
    }
}

function Set-ShortcutAppUserModelId([string]$ShortcutPath, [string]$AppId) {
    try {
        if (-not ('EdgeLite.ShellLinkProps' -as [type])) {
            $cs = @'
using System;
using System.Runtime.InteropServices;
using System.Runtime.InteropServices.ComTypes;

namespace EdgeLite {
    public static class ShellLinkProps {
        [ComImport]
        [Guid("886D8EEB-8CF2-4446-8D02-CDBA1DBDCF99")]
        [InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
        private interface IPropertyStore {
            int GetCount(out uint cProps);
            int GetAt(uint iProp, out PROPERTYKEY pkey);
            int GetValue(ref PROPERTYKEY key, out PROPVARIANT pv);
            int SetValue(ref PROPERTYKEY key, ref PROPVARIANT pv);
            int Commit();
        }

        [StructLayout(LayoutKind.Sequential, Pack = 4)]
        private struct PROPERTYKEY {
            public Guid fmtid;
            public uint pid;
        }

        [StructLayout(LayoutKind.Explicit)]
        private struct PROPVARIANT {
            [FieldOffset(0)] public ushort vt;
            [FieldOffset(8)] public IntPtr pwszVal;
        }

        [DllImport("shell32.dll", CharSet = CharSet.Unicode, PreserveSig = false)]
        private static extern void SHGetPropertyStoreFromParsingName(
            [MarshalAs(UnmanagedType.LPWStr)] string pszPath,
            IntPtr pbc,
            uint flags,
            [MarshalAs(UnmanagedType.LPStruct)] Guid riid,
            [MarshalAs(UnmanagedType.Interface)] out IPropertyStore ppv
        );

        public static void SetAppId(string lnkPath, string appId) {
            IPropertyStore store;
            Guid iid = new Guid("886D8EEB-8CF2-4446-8D02-CDBA1DBDCF99");
            // GPS_READWRITE = 0x2
            SHGetPropertyStoreFromParsingName(lnkPath, IntPtr.Zero, 0x2, iid, out store);
            if (store == null) return;
            try {
                PROPERTYKEY pk = new PROPERTYKEY();
                pk.fmtid = new Guid("9F4C2855-9F79-4B39-A8D0-E1D42DE1D5F3");
                pk.pid = 5; // PKEY_AppUserModel_ID
                PROPVARIANT pv = new PROPVARIANT();
                pv.vt = 31; // VT_LPWSTR
                pv.pwszVal = Marshal.StringToCoTaskMemUni(appId);
                try {
                    store.SetValue(ref pk, ref pv);
                    store.Commit();
                } finally {
                    if (pv.pwszVal != IntPtr.Zero) Marshal.FreeCoTaskMem(pv.pwszVal);
                }
            } finally {
                Marshal.ReleaseComObject(store);
            }
        }
    }
}
'@
            Add-Type -TypeDefinition $cs -ErrorAction Stop | Out-Null
        }
        [EdgeLite.ShellLinkProps]::SetAppId($ShortcutPath, $AppId)
    } catch {}
}

function Invoke-ShellIconRefresh {
    try {
        if (-not ('EdgeLite.ShellNotify' -as [type])) {
            $notifyCs = @'
using System;
using System.Runtime.InteropServices;

namespace EdgeLite {
    public static class ShellNotify {
        [DllImport("shell32.dll")]
        public static extern void SHChangeNotify(uint wEventId, uint uFlags, IntPtr dwItem1, IntPtr dwItem2);
    }
}
'@
            Add-Type -TypeDefinition $notifyCs -ErrorAction Stop | Out-Null
        }
        # SHCNE_ASSOCCHANGED = 0x08000000, SHCNF_IDLIST = 0x0000
        [EdgeLite.ShellNotify]::SHChangeNotify(0x08000000, 0x0000, [IntPtr]::Zero, [IntPtr]::Zero)
    } catch {}
    try {
        $ie4 = Join-Path $env:SystemRoot 'System32\ie4uinit.exe'
        if (Test-Path -LiteralPath $ie4) {
            Start-Process -FilePath $ie4 -ArgumentList '-show' -WindowStyle Hidden -Wait -ErrorAction SilentlyContinue | Out-Null
        }
    } catch {}
}

function Open-PanelAppWindow([string]$Url, [string]$DataDir, [string]$IconVer) {
    $launchUrl = $Url
    if ($IconVer) {
        if ($launchUrl -match '\?') {
            if ($launchUrl -notmatch 'format=html') { $launchUrl += '&format=html' }
            $launchUrl += "&v=$IconVer"
        } else {
            $launchUrl += "?format=html&v=$IconVer"
        }
    }
    $appProfileDir = Join-Path $DataDir 'app_profile'
    New-Item -ItemType Directory -Path $appProfileDir -Force | Out-Null

    $chromeCandidates = @(
        (Join-Path $env:ProgramFiles 'Google\Chrome\Application\chrome.exe'),
        (Join-Path ${env:ProgramFiles(x86)} 'Google\Chrome\Application\chrome.exe'),
        (Join-Path $env:LOCALAPPDATA 'Google\Chrome\Application\chrome.exe')
    )
    $chromeExe = Find-BrowserExe $chromeCandidates
    if ($chromeExe) {
        $argsList = @(
            "--app=$launchUrl",
            '--window-size=920,700',
            '--class=EdgeLiteV4',
            "--user-data-dir=$appProfileDir",
            '--no-first-run',
            '--no-default-browser-check'
        )
        Start-Process -FilePath $chromeExe -ArgumentList $argsList | Out-Null
        return 'Chrome --app (isolated profile)'
    }

    $edgeCandidates = @(
        (Join-Path ${env:ProgramFiles(x86)} 'Microsoft\Edge\Application\msedge.exe'),
        (Join-Path $env:ProgramFiles 'Microsoft\Edge\Application\msedge.exe'),
        (Join-Path $env:LOCALAPPDATA 'Microsoft\Edge\Application\msedge.exe')
    )
    $edgeExe = Find-BrowserExe $edgeCandidates
    if ($edgeExe) {
        $argsList = @(
            "--app=$launchUrl",
            '--window-size=920,700',
            '--class=EdgeLiteV4',
            "--user-data-dir=$appProfileDir",
            '--no-first-run',
            '--no-default-browser-check'
        )
        Start-Process -FilePath $edgeExe -ArgumentList $argsList | Out-Null
        return 'Edge --app (isolated profile)'
    }

    Start-Process $launchUrl | Out-Null
    return 'Default Browser'
}

try {
    # 1) 检查安装包完整性
    $scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
    $srcV4 = Join-Path $scriptDir 'v4_arch'
    $srcVersionFile = Join-Path $srcV4 'VERSION'
    if (Test-Path -LiteralPath $srcVersionFile) {
        $rawVer = ([System.IO.File]::ReadAllText($srcVersionFile, [System.Text.Encoding]::UTF8)).Trim()
        if ($rawVer) { $AppVersion = $rawVer }
    }
    $requiredFiles = @('__init__.py', 'carriers.py', 'http_framing.py', 'cloudflared_line.py', 'ngrok_line.py', 'ssh_backup.py', 'gateway_v4.py', 'dashboard.js', 'presence_slot.py', 'run_gateway.py', 'ARCHITECTURE.md', 'USER_ARC.md', 'test_v4.py', 'test_lines.py', 'test_ssh_backup.py')
    foreach ($rf in $requiredFiles) {
        $fp = Join-Path $srcV4 $rf
        if (-not (Test-Path -LiteralPath $fp)) {
            Fail-Install "安装包不完整，缺少文件：$fp`n请重新运行 EdgeLite_v4_Setup.exe（或完整解压 EdgeLite_v4_Installer.zip 后再双击 Install_EdgeLite_v4.vbs）。"
        }
    }

    # 2) 检查 Python 3.10+
    Write-Step "检查 Python 环境 (需要 3.10+)..."
    $py = Find-Python310Plus
    if (-not $py) {
        Fail-Install "未检测到可用的 Python 3.10 或更高版本。`n请先安装 Python 3.12（winget install Python.Python.3.12 或前往 python.org 并勾选 Add python.exe to PATH），然后重新运行 EdgeLite_v4_Setup.exe（或双击 Install_EdgeLite_v4.vbs）。"
    }
    Write-Ok "已检测到 Python $($py.Version): $($py.Executable)"

    # 3) 规范化目录并停止仅归属于当前安装目录的旧实例
    $InstallRoot = [System.IO.Path]::GetFullPath($InstallRoot).TrimEnd('\')
    $appDir  = Join-Path $InstallRoot 'app'
    $dataDir = Join-Path $InstallRoot 'data'
    $dstV4   = Join-Path $appDir 'v4_arch'

    Stop-OwnedTrayInstance -RootDir $InstallRoot -DataDir $dataDir
    Stop-OwnedV4Instance -RootDir $InstallRoot -DataDir $dataDir

    # 4) 分离部署 app\ 与 data\
    Write-Step "部署程序目录与数据目录..."
    New-Item -ItemType Directory -Path $dstV4 -Force | Out-Null
    New-Item -ItemType Directory -Path $dataDir -Force | Out-Null

    Get-ChildItem -LiteralPath $dstV4 -Force -ErrorAction SilentlyContinue | Remove-Item -Recurse -Force -ErrorAction SilentlyContinue
    foreach ($rf in $requiredFiles) {
        Copy-Item -LiteralPath (Join-Path $srcV4 $rf) -Destination (Join-Path $dstV4 $rf) -Force
    }
    if (Test-Path -LiteralPath $srcVersionFile) {
        Copy-Item -LiteralPath $srcVersionFile -Destination (Join-Path $dstV4 'VERSION') -Force
    }

    # 部署应用图标原语资产 (edgelite.svg / edgelite.ico / edgelite.png)
    $srcAssets = Join-Path $srcV4 'assets'
    $dstV4Assets = Join-Path $dstV4 'assets'
    $appAssets = Join-Path $appDir 'assets'
    New-Item -ItemType Directory -Path $dstV4Assets -Force | Out-Null
    New-Item -ItemType Directory -Path $appAssets -Force | Out-Null
    foreach ($af in @('edgelite.svg', 'edgelite.ico', 'edgelite.png', 'hero_host.png', 'hero_channel.png', 'hero_env.png', 'hero_recovery.png', 'hero_ok.png')) {
        $srcAsset = Join-Path $srcAssets $af
        if (Test-Path -LiteralPath $srcAsset) {
            Copy-Item -LiteralPath $srcAsset -Destination (Join-Path $dstV4Assets $af) -Force
            Copy-Item -LiteralPath $srcAsset -Destination (Join-Path $appAssets $af) -Force
        }
    }

    # 生成带 SHA-256 短哈希的图标副本 (edgelite_<hash>.ico)，彻底绕过 Windows Explorer 基于路径的图标缓存
    $iconVer = Get-FileShortHash (Join-Path $appAssets 'edgelite.ico')
    if ($iconVer -eq '00000000') {
        $iconVer = Get-FileShortHash (Join-Path $appAssets 'edgelite.png')
    }
    $icoBase = Join-Path $appAssets 'edgelite.ico'
    $versionedIcoPath = Join-Path $appAssets ("edgelite_$iconVer.ico")
    if (Test-Path -LiteralPath $icoBase) {
        Get-ChildItem -LiteralPath $appAssets -Filter 'edgelite_*.ico' -ErrorAction SilentlyContinue | Where-Object { $_.FullName -ne $versionedIcoPath } | Remove-Item -Force -ErrorAction SilentlyContinue
        Copy-Item -LiteralPath $icoBase -Destination $versionedIcoPath -Force
    }

    # 部署分发清单占位 (dist_manifest.json) 与可选系统托盘 helper (tray_icon.ps1)
    $srcManifest = Join-Path $scriptDir 'dist_manifest.json'
    if (Test-Path -LiteralPath $srcManifest) {
        Copy-Item -LiteralPath $srcManifest -Destination (Join-Path $appDir 'dist_manifest.json') -Force
    }
    $srcTray = Join-Path $scriptDir 'tray_icon.ps1'
    if (Test-Path -LiteralPath $srcTray) {
        Copy-Item -LiteralPath $srcTray -Destination (Join-Path $appDir 'tray_icon.ps1') -Force
    }

    $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
    $utf8Bom   = New-Object System.Text.UTF8Encoding($true)
    $asciiEnc  = [System.Text.Encoding]::ASCII

    # 5) 从单一真源拷贝零密钥独立运行入口 app\run_gateway.py
    $srcRunner = Join-Path $srcV4 'run_gateway.py'
    if (-not (Test-Path -LiteralPath $srcRunner)) {
        Fail-Install "安装包不完整，缺少单一真源入口文件：$srcRunner`n请重新运行 EdgeLite_v4_Setup.exe（或完整解压 EdgeLite_v4_Installer.zip）。"
    }
    Copy-Item -LiteralPath $srcRunner -Destination (Join-Path $appDir 'run_gateway.py') -Force

    # 6) 写入无黑框状态面板启动器 (open_panel.ps1 + open_panel.vbs) 与停止脚本
    $openPanelPs1 = @"
param([switch]`$Gui)
`$ErrorActionPreference = 'Stop'
`$env:PYTHONUTF8 = '1'
`$pyExe   = '$($py.Executable.Replace("'", "''"))'
`$appDir  = '$($appDir.Replace("'", "''"))'
`$dataDir = '$($dataDir.Replace("'", "''"))'
`$port    = $Port
`$iconVer = '$iconVer'
`$runtime = Join-Path `$dataDir 'runtime.json'

function Test-Health([string]`$HealthUrl) {
    try {
        `$r = Invoke-RestMethod -Uri `$HealthUrl -TimeoutSec 2 -ErrorAction Stop
        return (`$r -and `$r.status -eq 'ok')
    } catch {
        return `$false
    }
}

`$statusUrl = `$null
if (Test-Path -LiteralPath `$runtime) {
    try {
        `$rt = Get-Content -LiteralPath `$runtime -Raw -Encoding UTF8 | ConvertFrom-Json
        if (`$rt.health_url -and (Test-Health `$rt.health_url)) {
            `$statusUrl = `$rt.status_url
        }
    } catch {}
}

if (-not `$statusUrl) {
    `$runner = Join-Path `$appDir 'run_gateway.py'
    `$logOut = Join-Path `$dataDir 'gateway.log'
    `$logErr = Join-Path `$dataDir 'gateway.err.log'
    Start-Process -FilePath `$pyExe -ArgumentList @(`$runner, '--data-dir', `$dataDir, '--port', "`$port") -WorkingDirectory `$appDir -WindowStyle Hidden -RedirectStandardOutput `$logOut -RedirectStandardError `$logErr | Out-Null
    for (`$i = 0; `$i -lt 40; `$i++) {
        Start-Sleep -Milliseconds 300
        if (Test-Path -LiteralPath `$runtime) {
            try {
                `$rt = Get-Content -LiteralPath `$runtime -Raw -Encoding UTF8 | ConvertFrom-Json
                if (`$rt.health_url -and (Test-Health `$rt.health_url)) {
                    `$statusUrl = `$rt.status_url
                    break
                }
            } catch {}
        }
    }
}

function Find-BrowserExe([string[]]`$Candidates) {
    foreach (`$p in `$Candidates) {
        if (`$p -and (Test-Path -LiteralPath `$p)) {
            return `$p
        }
    }
    return `$null
}

function Open-PanelAppWindow([string]`$Url) {
    `$launchUrl = `$Url
    if (`$iconVer) {
        if (`$launchUrl -match '\?') {
            if (`$launchUrl -notmatch 'format=html') { `$launchUrl += '&format=html' }
            `$launchUrl += "&v=`$iconVer"
        } else {
            `$launchUrl += "?format=html&v=`$iconVer"
        }
    }
    `$appProfileDir = Join-Path `$dataDir 'app_profile'
    New-Item -ItemType Directory -Path `$appProfileDir -Force | Out-Null

    `$chromeCandidates = @(
        (Join-Path `$env:ProgramFiles 'Google\Chrome\Application\chrome.exe'),
        (Join-Path `${env:ProgramFiles(x86)} 'Google\Chrome\Application\chrome.exe'),
        (Join-Path `$env:LOCALAPPDATA 'Google\Chrome\Application\chrome.exe')
    )
    `$chromeExe = Find-BrowserExe `$chromeCandidates
    if (`$chromeExe) {
        `$argsList = @(
            "--app=`$launchUrl",
            '--window-size=920,700',
            '--class=EdgeLiteV4',
            "--user-data-dir=`$appProfileDir",
            '--no-first-run',
            '--no-default-browser-check'
        )
        Start-Process -FilePath `$chromeExe -ArgumentList `$argsList | Out-Null
        return 'Chrome --app (isolated profile)'
    }

    `$edgeCandidates = @(
        (Join-Path `${env:ProgramFiles(x86)} 'Microsoft\Edge\Application\msedge.exe'),
        (Join-Path `$env:ProgramFiles 'Microsoft\Edge\Application\msedge.exe'),
        (Join-Path `$env:LOCALAPPDATA 'Microsoft\Edge\Application\msedge.exe')
    )
    `$edgeExe = Find-BrowserExe `$edgeCandidates
    if (`$edgeExe) {
        `$argsList = @(
            "--app=`$launchUrl",
            '--window-size=920,700',
            '--class=EdgeLiteV4',
            "--user-data-dir=`$appProfileDir",
            '--no-first-run',
            '--no-default-browser-check'
        )
        Start-Process -FilePath `$edgeExe -ArgumentList `$argsList | Out-Null
        return 'Edge --app (isolated profile)'
    }

    Start-Process `$launchUrl | Out-Null
    return 'Default Browser'
}

if (`$statusUrl) {
    `$mode = Open-PanelAppWindow `$statusUrl
    if (-not `$Gui) { Write-Host "[OK] EdgeLite v4 已就绪 (`$mode): `$statusUrl" -ForegroundColor Green }
} else {
    `$errMsg = "未能启动 EdgeLite v4，请检查日志：`$dataDir\gateway.err.log"
    if (`$Gui) {
        try {
            Add-Type -AssemblyName System.Windows.Forms | Out-Null
            [System.Windows.Forms.MessageBox]::Show(`$errMsg, 'EdgeLite v4 状态面板', [System.Windows.Forms.MessageBoxButtons]::OK, [System.Windows.Forms.MessageBoxIcon]::Error) | Out-Null
        } catch {}
    } else {
        Write-Host "[错误] `$errMsg" -ForegroundColor Red
    }
    exit 1
}
"@ -replace "`r?`n", "`r`n"
    [System.IO.File]::WriteAllText((Join-Path $appDir 'open_panel.ps1'), $openPanelPs1, $utf8Bom)

    $openPanelVbs = @'
Option Explicit
Dim shell, fso, baseDir, scriptPath, cmd
Set shell = CreateObject("WScript.Shell")
Set fso = CreateObject("Scripting.FileSystemObject")
baseDir = fso.GetParentFolderName(WScript.ScriptFullName)
scriptPath = fso.BuildPath(baseDir, "open_panel.ps1")
cmd = "powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -WindowStyle Hidden -File """ & scriptPath & """ -Gui"
shell.Run cmd, 0, False
'@ -replace "`r?`n", "`r`n"
    [System.IO.File]::WriteAllText((Join-Path $appDir 'open_panel.vbs'), $openPanelVbs, $asciiEnc)

    $stopPs1 = @"
`$ErrorActionPreference = 'Stop'
`$rootNorm = '$($InstallRoot.Replace("'", "''"))'
`$runtimePath = Join-Path '$($dataDir.Replace("'", "''"))' 'runtime.json'
`$pidsToStop = New-Object System.Collections.Generic.HashSet[int]
if (Test-Path -LiteralPath `$runtimePath) {
    try {
        `$rt = Get-Content -LiteralPath `$runtimePath -Raw -Encoding UTF8 | ConvertFrom-Json
        if (`$rt -and `$rt.pid) { `$null = `$pidsToStop.Add([int]`$rt.pid) }
    } catch {}
}
try {
    `$procs = Get-CimInstance Win32_Process -Filter "Name LIKE 'python%'" -ErrorAction SilentlyContinue
    foreach (`$p in `$procs) {
        if (`$p.CommandLine -and `$p.CommandLine -like "*run_gateway.py*" -and `$p.CommandLine -like "*`$rootNorm*") {
            `$null = `$pidsToStop.Add([int]`$p.ProcessId)
        }
    }
} catch {}
foreach (`$procId in `$pidsToStop) {
    `$cim = Get-CimInstance Win32_Process -Filter "ProcessId = `$procId" -ErrorAction SilentlyContinue
    if (`$cim -and `$cim.CommandLine -like "*run_gateway.py*" -and `$cim.CommandLine -like "*`$rootNorm*") {
        Stop-Process -Id `$procId -Force -ErrorAction SilentlyContinue
    }
}
"@ -replace "`r?`n", "`r`n"
    [System.IO.File]::WriteAllText((Join-Path $appDir 'stop_gateway.ps1'), $stopPs1, $utf8Bom)

    # 拷贝卸载脚本到安装根目录
    foreach ($uf in @('uninstall.ps1', 'Uninstall_EdgeLite_v4.vbs')) {
        $uSrc = Join-Path $scriptDir $uf
        if (Test-Path -LiteralPath $uSrc) {
            Copy-Item -LiteralPath $uSrc -Destination (Join-Path $InstallRoot $uf) -Force
        }
    }

    # 7) 创建无黑框桌面快捷方式 (.lnk -> wscript.exe open_panel.vbs)
    if (-not $SkipDesktopShortcut) {
        $desktop = [Environment]::GetFolderPath('Desktop')
        if ($desktop -and (Test-Path -LiteralPath $desktop)) {
            # 清理旧版残留 .cmd 快捷启动器
            $legacyCmd = Join-Path $desktop 'EdgeLite v4 启动状态面板.cmd'
            if (Test-Path -LiteralPath $legacyCmd) {
                $txt = Get-Content -LiteralPath $legacyCmd -Raw -Encoding UTF8 -ErrorAction SilentlyContinue
                if ($txt -and $txt -like "*$appDir*") {
                    Remove-Item -LiteralPath $legacyCmd -Force -ErrorAction SilentlyContinue
                }
            }
            $lnkPath = Join-Path $desktop 'EdgeLite v4 状态面板.lnk'
            $wsh = New-Object -ComObject WScript.Shell
            $sc = $wsh.CreateShortcut($lnkPath)
            $sc.TargetPath = (Join-Path $env:SystemRoot 'System32\wscript.exe')
            $sc.Arguments = '"' + (Join-Path $appDir 'open_panel.vbs') + '"'
            $sc.WorkingDirectory = $appDir
            $sc.Description = '打开 EdgeLite v4 本机网关状态面板（无黑框）'
            $fallbackIcon = (Join-Path $env:SystemRoot 'System32\shell32.dll') + ',13'
            $sc.IconLocation = if (Test-Path -LiteralPath $versionedIcoPath) { "$versionedIcoPath,0" } elseif (Test-Path -LiteralPath $icoBase) { "$icoBase,0" } else { $fallbackIcon }
            $sc.Save()
            Set-ShortcutAppUserModelId -ShortcutPath $lnkPath -AppId 'local.edgelite.v4'
            Write-Ok "已创建桌面快捷方式: $lnkPath (AppUserModelID=local.edgelite.v4)"
        }
    }

    # 8) 注册用户级 HKCU 卸载信息（无需 UAC）
    if (-not $SkipRegistry) {
        $uninstallVbs = Join-Path $InstallRoot 'Uninstall_EdgeLite_v4.vbs'
        $uninstallPs1 = Join-Path $InstallRoot 'uninstall.ps1'
        New-Item -Path $UninstallKeyPath -Force | Out-Null
        Set-ItemProperty -Path $UninstallKeyPath -Name 'DisplayName' -Value 'EdgeLite v4'
        Set-ItemProperty -Path $UninstallKeyPath -Name 'DisplayVersion' -Value $AppVersion
        Set-ItemProperty -Path $UninstallKeyPath -Name 'Publisher' -Value 'EdgeLite Local'
        Set-ItemProperty -Path $UninstallKeyPath -Name 'InstallLocation' -Value $InstallRoot
        Set-ItemProperty -Path $UninstallKeyPath -Name 'InstallDate' -Value (Get-Date -Format 'yyyyMMdd')
        Set-ItemProperty -Path $UninstallKeyPath -Name 'UninstallString' -Value ("`"" + (Join-Path $env:SystemRoot 'System32\wscript.exe') + "`" `"" + $uninstallVbs + "`"")
        Set-ItemProperty -Path $UninstallKeyPath -Name 'QuietUninstallString' -Value ("powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File `"" + $uninstallPs1 + "`" -PurgeData")
        $fallbackIcon = (Join-Path $env:SystemRoot 'System32\shell32.dll') + ',13'
        $displayIconVal = if (Test-Path -LiteralPath $versionedIcoPath) { $versionedIcoPath } elseif (Test-Path -LiteralPath $icoBase) { $icoBase } else { $fallbackIcon }
        Set-ItemProperty -Path $UninstallKeyPath -Name 'DisplayIcon' -Value $displayIconVal
        Set-ItemProperty -Path $UninstallKeyPath -Name 'NoModify' -Value 1 -Type DWord
        Set-ItemProperty -Path $UninstallKeyPath -Name 'NoRepair' -Value 1 -Type DWord
        Set-ItemProperty -Path $UninstallKeyPath -Name 'EstimatedSize' -Value (Get-DirectorySizeKB $InstallRoot) -Type DWord
        Invoke-ShellIconRefresh
        Write-Ok "已注册用户级卸载入口并刷新图标缓存: $UninstallKeyPath"
    } else {
        Write-Ok "已跳过 HKCU 卸载注册表写入与图标缓存刷新 (-SkipRegistry)。"
    }

    Write-Ok "程序目录: $appDir"
    Write-Ok "数据目录: $dataDir"

    # 9) 启动后台守护进程并实测 /health HTTP 200
    if (-not $NoStart) {
        Write-Step "正在后台无窗启动 EdgeLite v4 并等待 /health 就绪..."
        $runner  = Join-Path $appDir 'run_gateway.py'
        $logOut  = Join-Path $dataDir 'gateway.log'
        $logErr  = Join-Path $dataDir 'gateway.err.log'
        $runtime = Join-Path $dataDir 'runtime.json'

        Start-Process -FilePath $py.Executable `
            -ArgumentList @($runner, '--data-dir', $dataDir, '--port', "$Port") `
            -WorkingDirectory $appDir `
            -WindowStyle Hidden `
            -RedirectStandardOutput $logOut `
            -RedirectStandardError $logErr | Out-Null

        $healthOk = $false
        $rtInfo = $null
        for ($i = 0; $i -lt 45; $i++) {
            Start-Sleep -Milliseconds 300
            if (Test-Path -LiteralPath $runtime) {
                try {
                    $rtInfo = Get-Content -LiteralPath $runtime -Raw -Encoding UTF8 | ConvertFrom-Json
                    if ($rtInfo -and $rtInfo.health_url) {
                        $resp = Invoke-RestMethod -Uri $rtInfo.health_url -TimeoutSec 2 -ErrorAction Stop
                        if ($resp -and $resp.status -eq 'ok') {
                            $healthOk = $true
                            break
                        }
                    }
                } catch {}
            }
        }

        if (-not $healthOk) {
            $errTail = ''
            if (Test-Path -LiteralPath $logErr) {
                $rawErr = Get-Content -LiteralPath $logErr -Raw -ErrorAction SilentlyContinue
                if ($rawErr) {
                    $errTail = "`n`n错误日志摘要：`n" + ($rawErr.Substring(0, [Math]::Min($rawErr.Length, 400)))
                }
            }
            Fail-Install "服务启动后未在规定时间内通过 /health 校验。`n请检查日志：$logErr$errTail"
        }

        Write-Ok "安装完成且 /health 绿灯通过！"
        if (-not $Gui) {
            Write-Host "  状态面板: $($rtInfo.status_url)" -ForegroundColor Green
            Write-Host "  健康检查: $($rtInfo.health_url)" -ForegroundColor Green
            Write-Host "  运行 PID: $($rtInfo.pid)" -ForegroundColor Green
            if ([int]$rtInfo.port -ne $Port) {
                Write-WarnLine "首选端口 $Port 已被占用，已自动回退至空闲端口 $($rtInfo.port)。"
            }
        }

        # 9.5) 可选启动零依赖系统托盘占位器 (通过 WScript.Shell 彻底脱离父进程句柄，失败不阻断守护进程)
        $trayScript = Join-Path $appDir 'tray_icon.ps1'
        if (-not $NoTray -and (Test-Path -LiteralPath $trayScript)) {
            try {
                $trayCmd = "powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -WindowStyle Hidden -File `"$trayScript`" -InstallRoot `"$InstallRoot`" -Port $($rtInfo.port)"
                $trayWsh = New-Object -ComObject WScript.Shell
                $null = $trayWsh.Run($trayCmd, 0, $false)
                if (-not $Gui) { Write-Ok "已启动系统托盘占位器 (tray_icon.ps1)。" }
            } catch {
                Write-WarnLine "托盘启动失败（不影响后台网关运行）：$($_.Exception.Message)"
            }
        }

        # 10) 成功闭环：以独立应用窗口模式打开状态面板（Chrome --app → Edge --app → 默认浏览器）
        if (-not $SkipBrowser -and $rtInfo -and $rtInfo.status_url) {
            $openMode = Open-PanelAppWindow -Url $rtInfo.status_url -DataDir $dataDir -IconVer $iconVer
            if (-not $Gui) { Write-Ok "已通过 $openMode 打开状态面板。" }
        }
    } else {
        Write-Ok "安装完成（按 -NoStart 参数跳过自动启动）。"
    }
    exit 0
} catch {
    Fail-Install ("安装过程中出现未预期错误：" + $_.Exception.Message)
}

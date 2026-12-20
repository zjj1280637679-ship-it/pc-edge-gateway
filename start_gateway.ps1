param(
    [switch]$NoTunnel,
    [switch]$Stop,
    [switch]$Daemon
)

$ErrorActionPreference = "Stop"
$GatewayDir = Split-Path -Parent $MyInvocation.MyCommand.Path

function Resolve-GatewayPython {
    if ($env:EDGE_GATEWAY_PYTHON -and (Test-Path $env:EDGE_GATEWAY_PYTHON)) {
        return $env:EDGE_GATEWAY_PYTHON
    }
    $localVenvs = @(
        (Join-Path $GatewayDir ".venv\Scripts\python.exe"),
        (Join-Path $GatewayDir "venv\Scripts\python.exe")
    )
    foreach ($v in $localVenvs) {
        if (Test-Path $v) { return $v }
    }
    $pyCmd = Get-Command python -ErrorAction SilentlyContinue
    if ($pyCmd) { return $pyCmd.Source }
    $pyLauncher = Get-Command py -ErrorAction SilentlyContinue
    if ($pyLauncher) {
        $resolved = (& $pyLauncher.Source -3 -c "import sys; print(sys.executable)" 2>$null | Select-Object -First 1)
        if ($resolved -and (Test-Path $resolved.Trim())) {
            return $resolved.Trim()
        }
    }
    throw "No suitable Python interpreter found. Set EDGE_GATEWAY_PYTHON or install Python 3.10+."
}

$PyExe = Resolve-GatewayPython
$DaemonPy = Join-Path $GatewayDir "gateway_daemon.py"
$ServerPy = Join-Path $GatewayDir "gateway_server.py"

if ($Stop) {
    & $PyExe $DaemonPy --stop
    Write-Host "[pc-edge-gateway] Stopped."
    exit 0
}

if ($Daemon) {
    $PywExe = Join-Path (Split-Path -Parent $PyExe) "pythonw.exe"
    $LaunchExe = if (Test-Path $PywExe) { $PywExe } else { $PyExe }
    $argList = @($DaemonPy)
    if ($NoTunnel) { $argList += "--no-tunnel" }
    Start-Process -FilePath $LaunchExe -ArgumentList $argList -WorkingDirectory $GatewayDir -WindowStyle Hidden
    Write-Host "[pc-edge-gateway] Daemon launched (NoTunnel=$NoTunnel)."
    exit 0
}

if ($NoTunnel) {
    & $PyExe $ServerPy
} else {
    & $PyExe $DaemonPy
}

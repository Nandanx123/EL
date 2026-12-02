param([switch]$DisableLiveCapture, [switch]$CentralMode)

$ErrorActionPreference = 'Stop'
$ProjectRoot = Split-Path -Parent $PSScriptRoot
Set-Location -LiteralPath $ProjectRoot
$VenvPython = Join-Path $ProjectRoot '.venv\Scripts\python.exe'
if (-not (Test-Path -LiteralPath $VenvPython)) {
    throw 'Run .\scripts\setup_windows.ps1 first.'
}
if (-not (Test-Path -LiteralPath (Join-Path $ProjectRoot 'data\users.sqlite3'))) {
    throw 'Create the first account first: .\.venv\Scripts\python.exe scripts\manage_users.py create --role admin'
}
if ($DisableLiveCapture) {
    $env:SENTINELX_ENABLE_LIVE_CAPTURE = '0'
} else {
    $env:SENTINELX_ENABLE_LIVE_CAPTURE = '1'
}
if ($CentralMode) {
    $env:SENTINELX_CENTRAL_MODE = '1'
    $env:SENTINELX_CENTRAL_DB = Join-Path $ProjectRoot 'data\runtime\central.sqlite3'
} else {
    $env:SENTINELX_CENTRAL_MODE = '0'
}
& $VenvPython -m streamlit run dashboard/app.py --server.address 127.0.0.1 --server.port 8501 --server.headless true --browser.gatherUsageStats false

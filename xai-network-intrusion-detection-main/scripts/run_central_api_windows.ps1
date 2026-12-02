$ErrorActionPreference = 'Stop'
$ProjectRoot = Split-Path -Parent $PSScriptRoot
Set-Location -LiteralPath $ProjectRoot
$VenvPython = Join-Path $ProjectRoot '.venv\Scripts\python.exe'
if (-not (Test-Path -LiteralPath $VenvPython)) { throw 'Run .\scripts\setup_windows.ps1 first.' }
$env:SENTINELX_CENTRAL_DB = Join-Path $ProjectRoot 'data\runtime\central.sqlite3'
& $VenvPython -m uvicorn central_api:app --host 127.0.0.1 --port 8000

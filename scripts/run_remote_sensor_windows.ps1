$ErrorActionPreference = 'Stop'
$ProjectRoot = Split-Path -Parent $PSScriptRoot
Set-Location -LiteralPath $ProjectRoot
$SensorPython = Join-Path $ProjectRoot '.sensor-venv\Scripts\python.exe'
if (-not (Test-Path -LiteralPath $SensorPython)) {
    throw 'Run .\scripts\setup_sensor_windows.ps1 first.'
}

Write-Host 'This sensor captures traffic visible to this Windows host and forwards flow metadata to the central SentinelX server.' -ForegroundColor Cyan
$env:SENTINELX_CENTRAL_URL = Read-Host 'Central ingestion URL (example: https://sentinelx.example.com/api)'
$env:SENTINELX_SENSOR_ID = Read-Host 'Sensor ID from the one-time enrollment output'
$secureToken = Read-Host 'Sensor token (input is hidden)' -AsSecureString
$tokenPtr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($secureToken)
try {
    $env:SENTINELX_SENSOR_TOKEN = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($tokenPtr)
    & $SensorPython sensor_service.py --remote
    if ($LASTEXITCODE -ne 0) { throw "Remote sensor exited with code $LASTEXITCODE." }
}
finally {
    if ($tokenPtr -ne [IntPtr]::Zero) { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($tokenPtr) }
    Remove-Item Env:\SENTINELX_SENSOR_TOKEN -ErrorAction SilentlyContinue
    Remove-Item Env:\SENTINELX_CENTRAL_URL -ErrorAction SilentlyContinue
    Remove-Item Env:\SENTINELX_SENSOR_ID -ErrorAction SilentlyContinue
}

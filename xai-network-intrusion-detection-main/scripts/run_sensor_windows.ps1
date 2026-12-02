$ErrorActionPreference = 'Stop'
$ProjectRoot = Split-Path -Parent $PSScriptRoot
Set-Location -LiteralPath $ProjectRoot
$SensorPython = Join-Path $ProjectRoot '.sensor-venv\Scripts\python.exe'
if (-not (Test-Path -LiteralPath $SensorPython)) {
    throw 'Run .\scripts\setup_sensor_windows.ps1 first.'
}
& $SensorPython sensor_service.py --serve

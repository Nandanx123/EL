$ErrorActionPreference = 'Stop'
$ProjectRoot = Split-Path -Parent $PSScriptRoot
Set-Location -LiteralPath $ProjectRoot

$SensorPython = Join-Path $ProjectRoot '.sensor-venv\Scripts\python.exe'
if (-not (Test-Path -LiteralPath $SensorPython)) {
    $DashboardPython = Join-Path $ProjectRoot '.venv\Scripts\python.exe'
    if (Test-Path -LiteralPath $DashboardPython) {
        & $DashboardPython -m venv .sensor-venv
    } elseif (Get-Command py -ErrorAction SilentlyContinue) {
        & py -3.11 --version 2>$null
        if ($LASTEXITCODE -eq 0) {
            & py -3.11 -m venv .sensor-venv
        } else {
            & py -3.12 -m venv .sensor-venv
        }
    } elseif (Get-Command python -ErrorAction SilentlyContinue) {
        & python -c "import sys; raise SystemExit(sys.version_info[:2] not in {(3, 11), (3, 12)})"
        if ($LASTEXITCODE -ne 0) {
            throw 'Install Python 3.11 or 3.12 from python.org, then rerun this script.'
        }
        & python -m venv .sensor-venv
    } else {
        throw 'Install Python 3.11 or 3.12 from python.org, then rerun this script.'
    }
}
if (-not (Test-Path -LiteralPath $SensorPython)) {
    throw 'Sensor virtual environment creation failed.'
}
& $SensorPython -m pip install --upgrade pip
if ($LASTEXITCODE -ne 0) { throw 'Sensor pip upgrade failed.' }
& $SensorPython -m pip install -r requirements-live.txt
if ($LASTEXITCODE -ne 0) { throw 'CICFlowMeter sensor dependency installation failed.' }
Write-Host ''
Write-Host 'Sensor setup complete. Install Npcap on this host.' -ForegroundColor Green
Write-Host 'For a local single-host dashboard, run from Administrator PowerShell: .\scripts\run_sensor_windows.ps1'
Write-Host 'For a central server, enroll a sensor there, then run from Administrator PowerShell: .\scripts\run_remote_sensor_windows.ps1'

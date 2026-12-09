$ErrorActionPreference = 'Stop'
$ProjectRoot = Split-Path -Parent $PSScriptRoot
Set-Location -LiteralPath $ProjectRoot

$VenvPython = Join-Path $ProjectRoot '.venv\Scripts\python.exe'
if (-not (Test-Path -LiteralPath $VenvPython)) {
    if (Get-Command py -ErrorAction SilentlyContinue) {
        & py -3.11 --version 2>$null
        if ($LASTEXITCODE -eq 0) {
            & py -3.11 -m venv .venv
        } else {
            & py -3.12 -m venv .venv
        }
    } elseif (Get-Command python -ErrorAction SilentlyContinue) {
        & python -c "import sys; raise SystemExit(sys.version_info[:2] not in {(3, 11), (3, 12)})"
        if ($LASTEXITCODE -ne 0) {
            throw 'Install Python 3.11 or 3.12 from python.org, then rerun this script.'
        }
        & python -m venv .venv
    } else {
        throw 'Install Python 3.11 or 3.12 from python.org, then rerun this script.'
    }
}
if (-not (Test-Path -LiteralPath $VenvPython)) {
    throw 'Virtual environment creation failed. Install Python 3.11/3.12 and retry.'
}
& $VenvPython -m pip install --upgrade pip
if ($LASTEXITCODE -ne 0) { throw 'pip upgrade failed.' }
& $VenvPython -m pip install -r requirements-deploy.txt
if ($LASTEXITCODE -ne 0) { throw 'Dashboard dependency installation failed.' }
Write-Host ''
Write-Host 'Setup complete. Create the first admin account with:' -ForegroundColor Green
Write-Host '.\.venv\Scripts\python.exe scripts\manage_users.py create --role admin'
Write-Host 'Then start the dashboard with: .\scripts\run_sentinelx_windows.ps1'
Write-Host 'For central browser access, run the API and dashboard in separate PowerShell windows:'
Write-Host '.\scripts\run_central_api_windows.ps1'
Write-Host '.\scripts\run_sentinelx_windows.ps1 -CentralMode'
Write-Host 'Enroll remote sensors with: .\.venv\Scripts\python.exe scripts\manage_sensors.py create --name "Sensor name"'
Write-Host 'For packet capture, install Npcap and run: .\scripts\setup_sensor_windows.ps1'

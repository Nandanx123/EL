param([Parameter(Mandatory = $true)][string]$ConfigPath)
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Security
$config = Get-Content -LiteralPath $ConfigPath -Raw | ConvertFrom-Json
$tokenBytes = [Convert]::FromBase64String([string]$config.token_dpapi_machine)
$token = [Text.Encoding]::UTF8.GetString([Security.Cryptography.ProtectedData]::Unprotect(
    $tokenBytes, $null, [Security.Cryptography.DataProtectionScope]::LocalMachine))
$logDir = Join-Path $env:ProgramData 'SentinelX\logs'
New-Item -ItemType Directory -Path $logDir -Force | Out-Null
$logPath = Join-Path $logDir ([string]$config.sensor_id + '.log')
Start-Transcript -LiteralPath $logPath -Append | Out-Null
try {
    $ProjectRoot = [string]$config.project_root
    $SensorPython = Join-Path $ProjectRoot '.sensor-venv\Scripts\python.exe'
    if (-not (Test-Path -LiteralPath $SensorPython)) { throw "Sensor Python missing: $SensorPython" }
    $env:SENTINELX_CENTRAL_URL = [string]$config.central_url
    $env:SENTINELX_SENSOR_ID = [string]$config.sensor_id
    $env:SENTINELX_SENSOR_TOKEN = $token
    Set-Location -LiteralPath $ProjectRoot
    & $SensorPython (Join-Path $ProjectRoot 'sensor_service.py') --remote
    if ($LASTEXITCODE -ne 0) { throw "Sensor agent exited with code $LASTEXITCODE." }
}
finally {
    Remove-Item Env:\SENTINELX_SENSOR_TOKEN -ErrorAction SilentlyContinue
    Remove-Item Env:\SENTINELX_CENTRAL_URL -ErrorAction SilentlyContinue
    Remove-Item Env:\SENTINELX_SENSOR_ID -ErrorAction SilentlyContinue
    $token = $null
    $tokenBytes = $null
    Stop-Transcript | Out-Null
}

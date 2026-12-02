param(
    [string]$CentralUrl,
    [string]$SensorId,
    [string]$Owner
)
$ErrorActionPreference = 'Stop'

function Test-Administrator {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = [Security.Principal.WindowsPrincipal]::new($identity)
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}
if (-not (Test-Administrator)) { throw 'Open PowerShell as Administrator, then run this installer again.' }

$ProjectRoot = Split-Path -Parent $PSScriptRoot
$SensorPython = Join-Path $ProjectRoot '.sensor-venv\Scripts\python.exe'
if (-not (Test-Path -LiteralPath $SensorPython)) {
    & powershell.exe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $PSScriptRoot 'setup_sensor_windows.ps1')
    if ($LASTEXITCODE -ne 0) { throw 'Sensor dependency setup failed.' }
}
if (-not (Test-Path -LiteralPath $SensorPython)) { throw 'Sensor Python environment was not created.' }

Write-Host 'This installs an authorized local capture agent. Install Npcap before continuing.' -ForegroundColor Cyan
if (-not $CentralUrl) { $CentralUrl = Read-Host 'SentinelX central API URL (for example https://sentinelx.example.com/api)' }
if (-not $SensorId) { $SensorId = Read-Host 'Sensor ID from the admin enrollment output' }
if (-not $Owner) { $Owner = Read-Host 'SentinelX username who may control this laptop (leave blank for admin-only)' }
if ($CentralUrl -notmatch '^https://|^http://(127\.0\.0\.1|localhost)(:\d+)?(/|$)') {
    throw 'Use HTTPS for a remote server. HTTP is allowed only for localhost development.'
}
if ($SensorId -notmatch '^sx-[a-f0-9]{16}$') { throw 'Sensor ID format is invalid.' }
$secureToken = Read-Host 'One-time sensor token (input is hidden)' -AsSecureString
$bstr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($secureToken)
try { $token = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($bstr) }
finally { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr) }
if (-not $token) { throw 'A sensor token is required.' }

# Machine DPAPI plus a restrictive ACL lets the SYSTEM scheduled task decrypt the token
# while preventing ordinary local users from reading the configuration file.
Add-Type -AssemblyName System.Security
$plain = [Text.Encoding]::UTF8.GetBytes($token)
$encrypted = [Security.Cryptography.ProtectedData]::Protect(
    $plain, $null, [Security.Cryptography.DataProtectionScope]::LocalMachine)
$configDir = Join-Path $env:ProgramData 'SentinelX'
New-Item -ItemType Directory -Path $configDir -Force | Out-Null
$acl = New-Object System.Security.AccessControl.DirectorySecurity
$acl.SetAccessRuleProtection($true, $false)
foreach ($entry in @(
    @('SYSTEM', 'FullControl'),
    @('BUILTIN\Administrators', 'FullControl')
)) {
    $account = New-Object System.Security.Principal.NTAccount($entry[0])
    $rule = New-Object System.Security.AccessControl.FileSystemAccessRule(
        $account, $entry[1], 'ContainerInherit,ObjectInherit', 'None', 'Allow')
    $acl.AddAccessRule($rule)
}
Set-Acl -LiteralPath $configDir -AclObject $acl
$config = [ordered]@{
    central_url = $CentralUrl.TrimEnd('/')
    sensor_id = $SensorId
    owner = $Owner
    token_dpapi_machine = [Convert]::ToBase64String($encrypted)
    project_root = $ProjectRoot
}
$configPath = Join-Path $configDir ($SensorId + '.json')
$config | ConvertTo-Json | Set-Content -LiteralPath $configPath -Encoding UTF8
$fileAcl = Get-Acl -LiteralPath $configPath
$fileAcl.SetAccessRuleProtection($true, $false)
foreach ($entry in @(@('SYSTEM', 'FullControl'), @('BUILTIN\Administrators', 'FullControl'))) {
    $account = New-Object System.Security.Principal.NTAccount($entry[0])
    $rule = New-Object System.Security.AccessControl.FileSystemAccessRule(
        $account, $entry[1], 'Allow')
    $fileAcl.AddAccessRule($rule)
}
Set-Acl -LiteralPath $configPath -AclObject $fileAcl
$token = $null
$plain = $null
$encrypted = $null

$taskName = 'SentinelX Sensor ' + $SensorId
$agentScript = Join-Path $PSScriptRoot 'start_remote_sensor_agent.ps1'
$powerShell = Join-Path $PSHOME 'powershell.exe'
$arguments = '-NoProfile -ExecutionPolicy Bypass -File "' + $agentScript + '" -ConfigPath "' + $configPath + '"'
$action = New-ScheduledTaskAction -Execute $powerShell -Argument $arguments
$trigger = New-ScheduledTaskTrigger -AtStartup
$principal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
$settings = New-ScheduledTaskSettingsSet -StartWhenAvailable -RestartCount 5 -RestartInterval (New-TimeSpan -Minutes 1) -ExecutionTimeLimit ([TimeSpan]::Zero)
Register-ScheduledTask -TaskName $taskName -Action $action -Trigger $trigger -Principal $principal -Settings $settings -Description 'SentinelX authorized local network sensor agent' -Force | Out-Null
Start-ScheduledTask -TaskName $taskName
Write-Host ''
Write-Host 'SentinelX sensor agent installed and started.' -ForegroundColor Green
Write-Host "Task: $taskName"
Write-Host 'Wait up to 10 seconds, then refresh the dashboard. The owner can choose an adapter and start capture there.'
Write-Host 'Check status with: Get-ScheduledTask -TaskName ' $taskName

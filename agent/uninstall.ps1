$ErrorActionPreference = 'Stop'

$task = Get-ScheduledTask -TaskName 'ZeroShield Agent' -ErrorAction SilentlyContinue
if ($task) {
    Stop-ScheduledTask -TaskName 'ZeroShield Agent' -ErrorAction SilentlyContinue
    Unregister-ScheduledTask -TaskName 'ZeroShield Agent' -Confirm:$false
}

$stateDirectory = Join-Path $env:APPDATA 'ZeroShield'
if (Test-Path -LiteralPath $stateDirectory) {
    Remove-Item -LiteralPath $stateDirectory -Recurse -Force
}
Write-Host 'ZeroShield Agent task and this user profile’s locally stored agent credential have been removed.'
Write-Host 'Remove the device from ZeroShield Endpoint Monitoring to revoke its server credential.'

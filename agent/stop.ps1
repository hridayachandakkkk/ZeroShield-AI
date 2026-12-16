$ErrorActionPreference = 'Stop'
Stop-ScheduledTask -TaskName 'ZeroShield Agent' -ErrorAction Stop
Write-Host 'ZeroShield Agent stopped. Its logon task remains installed.'

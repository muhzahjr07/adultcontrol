<#
.SYNOPSIS
  Installs RiskGuard Daemon as a LocalSystem Windows Service with restart-on-failure
  watchdog and restricted service DACL (Risk Technologies).
#>
param(
  [string]$InstallDir = "C:\Program Files\Risk Technologies\RiskGuard",
  [string]$DataDir = "C:\ProgramData\Risk Technologies\RiskGuard"
)

$ErrorActionPreference = "Stop"
New-Item -ItemType Directory -Force -Path $InstallDir, $DataDir | Out-Null

$DaemonExe = Join-Path $InstallDir "riskguard-daemon.exe"
$BinPath = "`"$DaemonExe`" --data-dir `"$DataDir`" --dns-bind 127.0.0.1:53 --ipc-bind 127.0.0.1:17420 --enforce-process-kill"

sc.exe create RiskGuardDaemon binPath= $BinPath start= auto obj= LocalSystem DisplayName= "RiskGuard Protection Daemon (Risk Technologies)"
sc.exe description RiskGuardDaemon "Enforces adult content filtering, app schedules, daily quotas, and uninstall protection."
# Auto-restart after 3 seconds on any failure
sc.exe failure RiskGuardDaemon reset= 86400 actions= restart/3000/restart/3000/restart/3000
# Lock DataDir ACL to SYSTEM + Administrators only
icacls $DataDir /inheritance:r /grant:r "SYSTEM:(OI)(CI)F" "Administrators:(OI)(CI)F" | Out-Null
sc.exe start RiskGuardDaemon

Write-Host "RiskGuard Daemon installed and running."

<#
.SYNOPSIS
  Token-gated Windows Uninstaller for RiskGuard (Risk Technologies).
  Requires a signed 15-minute Uninstall Token from RiskGuard Admin Mode.
#>
param(
  [Parameter(Mandatory = $true)]
  [string]$TokenJson,
  [string]$InstallDir = "C:\Program Files\Risk Technologies\RiskGuard",
  [string]$DataDir = "C:\ProgramData\Risk Technologies\RiskGuard"
)

$ErrorActionPreference = "Stop"
$CliExe = Join-Path $InstallDir "riskguard-cli.exe"

& $CliExe --data-dir $DataDir verify-uninstall-token --token-json $TokenJson
if ($LASTEXITCODE -ne 0) {
  throw "Uninstall denied: invalid or expired Uninstall Token."
}

sc.exe stop RiskGuardDaemon
Start-Sleep -Seconds 2
sc.exe delete RiskGuardDaemon
Write-Host "RiskGuard service removed cleanly."

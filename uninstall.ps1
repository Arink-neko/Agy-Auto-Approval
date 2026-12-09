<#
.SYNOPSIS
    Uninstall Agy-Auto-Approval plugin from Antigravity.
#>
[CmdletBinding()]
param(
    [switch]$RemoveData
)

$PluginDir = Join-Path $env:USERPROFILE ".gemini\config\plugins\agy-auto-approval"
$HomeDir = Join-Path $env:USERPROFILE ".agy-auto-approval"

if (Test-Path $PluginDir) {
    Remove-Item $PluginDir -Recurse -Force
    Write-Host "Removed plugin: $PluginDir"
}

if ($RemoveData -and (Test-Path $HomeDir)) {
    Remove-Item $HomeDir -Recurse -Force
    Write-Host "Removed runtime data: $HomeDir"
} else {
    Write-Host "Kept runtime configs/snapshots in $HomeDir (pass -RemoveData to delete)."
}

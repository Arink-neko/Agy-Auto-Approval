<#
.SYNOPSIS
    Install Agy-Auto-Approval for Google Antigravity on Windows.
#>
[CmdletBinding()]
param(
    [string]$PythonExe = "",
    [switch]$CompileLauncher
)

$ErrorActionPreference = "Stop"

$RepoRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
$HomeDir = Join-Path $env:USERPROFILE ".agy-auto-approval"
$PluginDir = Join-Path $env:USERPROFILE ".gemini\config\plugins\agy-auto-approval"

if (-not $PythonExe) {
    $pyCmd = Get-Command python -ErrorAction SilentlyContinue
    if (-not $pyCmd) { $pyCmd = Get-Command py -ErrorAction SilentlyContinue }
    if (-not $pyCmd) {
        throw "Python 3 not found in PATH. Please install Python 3.10+ or pass -PythonExe <path>."
    }
    $PythonExe = $pyCmd.Source
}

Write-Host "[1/4] Deploying core engine to $HomeDir ..."
New-Item -ItemType Directory -Path "$HomeDir\src", "$HomeDir\bin", "$HomeDir\logs", "$HomeDir\state", "$HomeDir\snapshots" -Force | Out-Null
Copy-Item "$RepoRoot\core\agy_auto_approval.py" "$HomeDir\src\agy_auto_approval.py" -Force
Copy-Item "$RepoRoot\core\launcher.c" "$HomeDir\src\launcher.c" -Force

if (-not (Test-Path "$HomeDir\config.toml")) {
    Copy-Item "$RepoRoot\core\config.toml" "$HomeDir\config.toml"
}
if (-not (Test-Path "$HomeDir\allowlist.json")) {
    Copy-Item "$RepoRoot\core\allowlist.json" "$HomeDir\allowlist.json"
}

$HookCmdPrefix = "`"$PythonExe`" -X utf8 `"$HomeDir\src\agy_auto_approval.py`""

if ($CompileLauncher) {
    $gcc = Get-Command gcc -ErrorAction SilentlyContinue
    if ($gcc) {
        Write-Host "[2/4] Compiling native Windows launcher with gcc ..."
        & $gcc.Source -O2 -municode "$HomeDir\src\launcher.c" -o "$HomeDir\bin\agy-auto-approval.exe"
        if ($LASTEXITCODE -eq 0 -and (Test-Path "$HomeDir\bin\agy-auto-approval.exe")) {
            $HookCmdPrefix = "`"$HomeDir\bin\agy-auto-approval.exe`""
        }
    } else {
        Write-Warning "gcc not found; falling back to direct Python hook invocation."
    }
} else {
    Write-Host "[2/4] Using Python runtime directly: $PythonExe"
}

Write-Host "[3/4] Installing Antigravity plugin to $PluginDir ..."
if (Test-Path $PluginDir) { Remove-Item $PluginDir -Recurse -Force }
Copy-Item "$RepoRoot\plugin" $PluginDir -Recurse -Force

$hooksObj = @{
    "agy-auto-approval" = @{
        enabled = $true
        PreToolUse = @(
            @{
                matcher = "*"
                hooks = @(
                    @{
                        type = "command"
                        command = "$HookCmdPrefix hook"
                        timeout = 55
                    }
                )
            }
        )
        PostToolUse = @(
            @{
                matcher = "run_command|write_file|edit_file|write_to_file|replace_file_content|multi_replace_file_content"
                hooks = @(
                    @{
                        type = "command"
                        command = "$HookCmdPrefix post-tool"
                        timeout = 10
                    }
                )
            }
        )
    }
}
$hooksJson = $hooksObj | ConvertTo-Json -Depth 10
[System.IO.File]::WriteAllText("$PluginDir\hooks.json", $hooksJson + "`n", (New-Object System.Text.UTF8Encoding $false))

Write-Host "[4/4] Running doctor check ..."
& $PythonExe -X utf8 "$HomeDir\src\agy_auto_approval.py" doctor
Write-Host ""
Write-Host "Installation complete! Restart Antigravity or reload plugins to activate Agy-Auto-Approval." -ForegroundColor Green

$ErrorActionPreference = 'Stop'
$scriptPath = Join-Path $PSScriptRoot '..\scripts\windows-smoke.ps1'
$tokens = $null
$parseErrors = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile($scriptPath, [ref]$tokens, [ref]$parseErrors)
if ($parseErrors.Count) { throw ($parseErrors | Out-String) }
$function = $ast.Find({ param($node) $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq 'Invoke-SandboxJson' }, $true)
if ($null -eq $function) { throw 'Invoke-SandboxJson was not found in windows-smoke.ps1' }
Invoke-Expression $function.Extent.Text

$hostExe = Join-Path $PSHOME 'pwsh.exe'
if (-not (Test-Path $hostExe)) { $hostExe = Join-Path $PSHOME 'pwsh' }
if (-not (Test-Path $hostExe)) { $hostExe = Join-Path $PSHOME 'powershell.exe' }
if (-not (Test-Path $hostExe)) { throw 'PowerShell executable was not found' }
function Get-TestArguments {
    param([string]$Command)
    $encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($Command))
    @('-NoProfile', '-NonInteractive', '-EncodedCommand', $encoded)
}

$PSNativeCommandUseErrorActionPreference = $true
$global:LASTEXITCODE = 0
$jsonCommand = 'Write-Output ''{"exit_code":42,"termination_reason":"exit"}''; exit 42'
$json = Invoke-SandboxJson -Executable $hostExe -Arguments (Get-TestArguments $jsonCommand)
if ($json.ExitCode -ne 42 -or $null -eq $json.Result -or $json.Result.exit_code -ne 42 -or $json.Result.termination_reason -ne 'exit') {
    throw "JSON/exit capture failed: $($json | ConvertTo-Json -Compress)"
}
if ($PSNativeCommandUseErrorActionPreference -ne $true) { throw 'Native command preference was not restored' }
if ($LASTEXITCODE -ne 0) { throw 'Native exit code leaked after capture' }

$failureCommand = 'Write-Output ''{"exit_code":0,"termination_reason":"internal_error","error":"CreateProcessAsUser: 2"}''; exit 125'
$failure = Invoke-SandboxJson -Executable $hostExe -Arguments (Get-TestArguments $failureCommand)
if ($failure.ExitCode -ne 125 -or $null -eq $failure.Result -or $failure.Result.exit_code -ne 0 -or $failure.Result.termination_reason -ne 'internal_error' -or $failure.Result.error -ne 'CreateProcessAsUser: 2') {
    throw "Internal error must stay distinct from payload exit 42: $($failure | ConvertTo-Json -Compress)"
}
if ($LASTEXITCODE -ne 0) { throw 'Internal error exit code leaked after capture' }

$invalid = Invoke-SandboxJson -Executable $hostExe -Arguments (Get-TestArguments 'Write-Output not-json; exit 2')
if ($invalid.ExitCode -ne 2 -or $null -ne $invalid.Result -or $invalid.Output -ne 'not-json') {
    throw "Invalid JSON diagnostics failed: $($invalid | ConvertTo-Json -Compress)"
}
$attackSource = Get-Content (Join-Path $PSScriptRoot 'attacks\attacks.cpp') -Raw
$standaloneSource = Get-Content (Join-Path $PSScriptRoot 'attacks\attack_registry.cpp') -Raw
if ($attackSource -notmatch 'L"SAM\\\\SAM"' -or $standaloneSource -notmatch 'L"SAM\\\\SAM"') {
    throw 'Smoke and standalone A12 must probe the protected SAM subkey, not just the parent key.'
}
$stabilitySource = Get-Content (Join-Path $PSScriptRoot '..\scripts\windows-stability.ps1') -Raw
if ($stabilitySource -match '\$pid\b') { throw 'Stability must not assign or use the read-only automatic $PID variable.' }
Write-Host 'Windows smoke helper tests passed.'

$ErrorActionPreference = 'Stop'
trap {
    $message = $_.Exception.Message -replace '%', '%25' -replace '\r', '%0D' -replace '\n', '%0A'
    Write-Output "::error::$message"
    exit 1
}
$scriptPath = Join-Path $PSScriptRoot '..\scripts\windows-smoke.ps1'
$tokens = $null
$parseErrors = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile($scriptPath, [ref]$tokens, [ref]$parseErrors)
if ($parseErrors.Count) { throw ($parseErrors | Out-String) }
$function = $ast.Find({ param($node) $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq 'Invoke-SandboxJson' }, $true)
if ($null -eq $function) { throw 'Invoke-SandboxJson was not found in windows-smoke.ps1' }
Invoke-Expression $function.Extent.Text

$hostExe = Join-Path $PSHOME 'pwsh.exe'
if (-not (Test-Path $hostExe)) { $hostExe = Join-Path $PSHOME 'powershell.exe' }
if (-not (Test-Path $hostExe)) { throw 'PowerShell executable was not found' }
$fixture = Join-Path ([IO.Path]::GetTempPath()) (([guid]::NewGuid().ToString()) + '.ps1')
try {
    @'
param([string]$Mode)
if ($Mode -eq 'json') {
    Write-Output '{"exit_code":42,"termination_reason":"exit"}'
    exit 42
}
Write-Output 'not-json'
exit 2
'@ | Set-Content -Path $fixture -Encoding UTF8

    $PSNativeCommandUseErrorActionPreference = $true
    $json = Invoke-SandboxJson -Executable $hostExe -Arguments @('-NoProfile', '-NonInteractive', '-File', $fixture, 'json')
    if ($json.ExitCode -ne 42 -or $null -eq $json.Result -or $json.Result.exit_code -ne 42 -or $json.Result.termination_reason -ne 'exit') {
        throw "JSON/exit capture failed: $($json | ConvertTo-Json -Compress)"
    }
    if ($PSNativeCommandUseErrorActionPreference -ne $true) { throw 'Native command preference was not restored' }

    $invalid = Invoke-SandboxJson -Executable $hostExe -Arguments @('-NoProfile', '-NonInteractive', '-File', $fixture, 'invalid')
    if ($invalid.ExitCode -ne 2 -or $null -ne $invalid.Result -or $invalid.Output -ne 'not-json') {
        throw "Invalid JSON diagnostics failed: $($invalid | ConvertTo-Json -Compress)"
    }
} finally {
    Remove-Item $fixture -Force -ErrorAction SilentlyContinue
}
Write-Host 'Windows smoke helper tests passed.'

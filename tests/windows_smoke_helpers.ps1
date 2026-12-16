$ErrorActionPreference = 'Stop'
$scriptPath = Join-Path $PSScriptRoot '..\scripts\windows-smoke.ps1'
$tokens = $null
$parseErrors = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile($scriptPath, [ref]$tokens, [ref]$parseErrors)
if ($parseErrors.Count) { throw ($parseErrors | Out-String) }
foreach ($name in @('Invoke-SandboxJson', 'Get-SandboxServiceDiagnostic')) {
    $function = $ast.Find({ param($node) $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq $name }, $true)
    if ($null -eq $function) { throw "$name was not found in windows-smoke.ps1" }
    Invoke-Expression $function.Extent.Text
}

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
function Get-Process {
    [CmdletBinding()]
    param([string]$Name)
    [pscustomobject]@{ Id = 123; HandleCount = 45; Threads = @(1, 2) }
}
$fixture = Join-Path ([IO.Path]::GetTempPath()) ('sandbox-smoke-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $fixture -Force | Out-Null
try {
    @('2026-01-01 START run=old', '2026-01-01 MEMORY n=1 phase=old rss=1 private=2 handles=3',
      '2026-01-01 START run=current', '2026-01-01 MEMORY n=2 phase=state rss=10 private=20 handles=30 memory_error=0',
      '2026-01-01 MEMORY n=2 phase=trace rss=11 private=21 handles=31 memory_error=0',
      '2026-01-01 PIPE ERROR: mock timeout') | Set-Content -LiteralPath (Join-Path $fixture 'sandbox.log')
    $diagnostic = Get-SandboxServiceDiagnostic -Root $fixture
    if ($diagnostic -notmatch 'service pid=123 handles=45 threads=2' -or $diagnostic -notmatch 'state=10/20/30, trace=11/21/31' -or
        $diagnostic -notmatch 'PIPE ERROR: mock timeout' -or $diagnostic -match 'old=') {
        throw "Service diagnostics did not isolate the last run: $diagnostic"
    }
} finally { Remove-Item -LiteralPath $fixture -Recurse -Force -ErrorAction SilentlyContinue }
Write-Host 'Windows smoke helper tests passed.'

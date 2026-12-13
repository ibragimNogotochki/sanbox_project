param(
    [string]$BuildDir = (Join-Path $PSScriptRoot '..\build'),
    [switch]$Setup,
    [switch]$Attacks,
    [switch]$StrictOnly,
    [switch]$ConfirmDisposableVM
)
$ErrorActionPreference = 'Stop'
if (-not $ConfirmDisposableVM) { throw 'This script is VM-only. Create a snapshot, then pass -ConfirmDisposableVM.' }

function Invoke-SandboxJson {
    param([string]$Executable, [string[]]$Arguments)
    $oldErrorPreference = $ErrorActionPreference
    $oldNativePreference = $PSNativeCommandUseErrorActionPreference
    $ErrorActionPreference = 'Continue'
    # A nonzero payload exit code is expected (for example, 42).
    $PSNativeCommandUseErrorActionPreference = $false
    try {
        $lines = @(& $Executable @Arguments 2>&1)
        $code = $LASTEXITCODE
    } finally {
        $ErrorActionPreference = $oldErrorPreference
        $PSNativeCommandUseErrorActionPreference = $oldNativePreference
    }
    [string]$text = $lines -join [Environment]::NewLine
    $result = $null
    if ($text.Trim()) {
        try { $result = ConvertFrom-Json -InputObject $text -ErrorAction Stop } catch {
            foreach ($line in $lines) {
                if ($null -eq $line) { continue }
                $candidate = $line.ToString().Trim()
                if ($candidate.StartsWith('{')) {
                    try { $result = ConvertFrom-Json -InputObject $candidate -ErrorAction Stop; break } catch { }
                }
            }
        }
    }
    [pscustomobject]@{ ExitCode = $code; Output = $text; Result = $result }
}

$root = 'C:\ProgramData\Sandbox'
$payloadRoot = Join-Path $root 'payloads'
$cli = Join-Path $BuildDir 'sandboxctl.exe'
$service = Join-Path $BuildDir 'SandboxService.exe'
if (-not (Test-Path $cli)) { $cli = Join-Path $BuildDir 'Release\sandboxctl.exe'; $service = Join-Path $BuildDir 'Release\SandboxService.exe' }
if (-not (Test-Path $cli)) { throw 'Build the project first: cmake --build build --config Release' }
if ($Setup) {
    & $service --setup
    if ($LASTEXITCODE -ne 0) { throw 'Service setup failed.' }
    & $service --install
    if ($LASTEXITCODE -ne 0) { throw 'Service install failed.' }
    & $service --start
    if ($LASTEXITCODE -ne 0) { throw 'Service start failed.' }
}
$ready = $false
for ($i = 0; $i -lt 10; $i++) { try { & $cli ping; if ($LASTEXITCODE -eq 0) { $ready = $true; break } } catch { } Start-Sleep -Milliseconds 500 }
if (-not $ready) { throw 'Service did not become ready.' }
& $cli profiles
if ($LASTEXITCODE -ne 0) { throw 'profiles failed.' }
$strict = Invoke-SandboxJson -Executable $cli -Arguments @('--json', 'run', '--profile', 'strict', '--exe', 'cmd.exe', '--arg', '/c', '--arg', 'exit', '--arg', '42')
if ($strict.ExitCode -ne 42 -or $null -eq $strict.Result -or $strict.Result.exit_code -ne 42 -or $strict.Result.termination_reason -ne 'exit') {
    throw "strict cmd.exe exit 42 failed (CLI exit $($strict.ExitCode)): $($strict.Output)"
}
if ($StrictOnly) { Write-Host 'Windows strict smoke check completed.'; return }
$payload = Join-Path $BuildDir 'sandbox_payload.exe'
if (-not (Test-Path $payload)) { $payload = Join-Path $BuildDir 'Release\sandbox_payload.exe' }
if (-not (Test-Path $payload)) { throw 'sandbox_payload.exe not found' }
New-Item -ItemType Directory -Force -Path $payloadRoot | Out-Null
Copy-Item $payload (Join-Path $payloadRoot 'sandbox_payload.exe') -Force
$env:SANDBOX_INTEGRATION = '1'
$tests = Join-Path $BuildDir 'sandbox_tests.exe'
if (-not (Test-Path $tests)) { $tests = Join-Path $BuildDir 'Release\sandbox_tests.exe' }
& $tests --integration (Join-Path $payloadRoot 'sandbox_payload.exe')
if ($LASTEXITCODE -ne 0) { throw 'Windows integration tests failed.' }
if ($Attacks) {
    $attack = Join-Path $BuildDir 'sandbox_attacks.exe'
    $dll = Join-Path $BuildDir 'sandbox_unsigned.dll'
    if (-not (Test-Path $attack)) { $attack = Join-Path $BuildDir 'Release\sandbox_attacks.exe'; $dll = Join-Path $BuildDir 'Release\sandbox_unsigned.dll' }
    Copy-Item $attack (Join-Path $payloadRoot 'sandbox_attacks.exe') -Force
    if (Test-Path $dll) { Copy-Item $dll (Join-Path $payloadRoot 'sandbox_unsigned.dll') -Force }
    $cases = @('A1','A2','A4','A7','A10','A11','A12','A14','A16','A17','A18','A20')
    $servicePid = (Get-Process SandboxService -ErrorAction Stop).Id
    foreach ($case in $cases) {
        $caseArgs = @('--json','run','--profile','jit-friendly','--timeout-ms','5000','--exe',(Join-Path $payloadRoot 'sandbox_attacks.exe'),'--arg',$case)
        if ($case -eq 'A11' -or $case -eq 'A17') { $caseArgs += @('--arg',[string]$servicePid) }
        $result = Invoke-SandboxJson -Executable $cli -Arguments $caseArgs
        if ($result.ExitCode -ne 0 -or $null -eq $result.Result -or $result.Result.termination_reason -ne 'exit' -or $result.Result.exit_code -ne 0) {
            throw "$case failed (CLI exit $($result.ExitCode)): $($result.Output)"
        }
    }
    $reasonCases = @{
        A3 = @('spawn_attempt'); A5 = @('memory_limit_commit','memory_limit'); A6 = @('cpu_limit','timeout');
        A13 = @('output_limit'); A15 = @('timeout'); A19 = @('spawn_attempt')
    }
    foreach ($case in $reasonCases.Keys) {
        $limit = if ($case -eq 'A6') { 1000 } elseif ($case -eq 'A15') { 1500 } else { 5000 }
        $reasonArgs = @('--json', 'run', '--profile', 'jit-friendly', '--timeout-ms', $limit, '--max-output-bytes', 65536, '--exe', (Join-Path $payloadRoot 'sandbox_attacks.exe'), '--arg', $case)
        $result = Invoke-SandboxJson -Executable $cli -Arguments $reasonArgs
        if ($null -eq $result.Result -or $reasonCases[$case] -notcontains $result.Result.termination_reason) {
            throw "$case failed (CLI exit $($result.ExitCode)): $($result.Output)"
        }
    }
    Write-Host 'A8 requires a lab strict profile with microsoft_only=false; A9 requires a Microsoft-signed host/test-signing arrangement. See tests/attacks/expectations.json.'
}
Write-Host 'Windows smoke checks completed.'

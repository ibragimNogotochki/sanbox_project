[CmdletBinding()]
param(
    [string]$BuildDir = (Join-Path $PSScriptRoot '..\build'),
    [ValidateSet('fs-write', 'registry', 'child', 'breakaway', 'process', 'privilege', 'output', 'cpu', 'dynamic')]
    [string[]]$Cases = @(),
    [switch]$SkipCopy,
    [switch]$ConfirmDisposableVM
)

$ErrorActionPreference = 'Stop'
if (-not $ConfirmDisposableVM) { throw 'VM-only: create a snapshot and pass -ConfirmDisposableVM. These programs must run through SandboxRunner.' }

function Get-BuildFile {
    param([string]$Name)
    $candidate = Join-Path $BuildDir $Name
    if (-not (Test-Path -LiteralPath $candidate)) { $candidate = Join-Path (Join-Path $BuildDir 'Release') $Name }
    if (-not (Test-Path -LiteralPath $candidate)) { throw "$Name not found under $BuildDir; build with SANDBOX_BUILD_ATTACK_DEMOS=ON." }
    (Resolve-Path -LiteralPath $candidate).Path
}

function Invoke-AttackJson {
    param([string]$Executable, [string[]]$Arguments)
    $oldErrorPreference = $ErrorActionPreference
    $oldNativePreference = $PSNativeCommandUseErrorActionPreference
    $oldExitCode = $LASTEXITCODE
    $ErrorActionPreference = 'Continue'
    $PSNativeCommandUseErrorActionPreference = $false
    try {
        $lines = @(& $Executable @Arguments 2>&1)
        $code = $LASTEXITCODE
    } finally {
        $ErrorActionPreference = $oldErrorPreference
        $PSNativeCommandUseErrorActionPreference = $oldNativePreference
        $global:LASTEXITCODE = if ($null -eq $oldExitCode) { 0 } else { $oldExitCode }
    }
    $text = ($lines -join [Environment]::NewLine).Trim()
    $result = $null
    if ($text) {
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

$definitions = @{
    'fs-write' = @{ Executable = 'attack_fs_write.exe'; Profile = 'jit-friendly'; Timeout = 5000; Reasons = @('exit'); Exit = 0; Markers = @('case=fs-write target=system32 status=blocked', 'case=fs-write target=programfiles status=blocked') }
    'registry' = @{ Executable = 'attack_registry.exe'; Profile = 'jit-friendly'; Timeout = 5000; Reasons = @('exit'); Exit = 0; Markers = @('case=registry target=sam operation=read status=blocked', 'case=registry target=services operation=write status=blocked') }
    'child' = @{ Executable = 'attack_child.exe'; Profile = 'jit-friendly'; Timeout = 5000; Reasons = @('spawn_attempt'); Markers = @() }
    'breakaway' = @{ Executable = 'attack_child.exe'; Profile = 'jit-friendly'; Timeout = 5000; Reasons = @('exit', 'spawn_attempt'); Markers = @() }
    'process' = @{ Executable = 'attack_process.exe'; Profile = 'jit-friendly'; Timeout = 5000; Reasons = @('exit'); Exit = 0; Markers = @('case=process access=vm-read status=blocked', 'case=process access=terminate status=blocked') }
    'privilege' = @{ Executable = 'attack_privilege.exe'; Profile = 'jit-friendly'; Timeout = 5000; Reasons = @('exit'); Exit = 0; Markers = @('case=privilege privilege=SeDebugPrivilege status=blocked', 'case=privilege privilege=SeLoadDriverPrivilege status=blocked') }
    'output' = @{ Executable = 'attack_output.exe'; Profile = 'jit-friendly'; Timeout = 5000; Reasons = @('output_limit'); Markers = @('case=output status=running') }
    'cpu' = @{ Executable = 'attack_cpu.exe'; Profile = 'jit-friendly'; Timeout = 4000; Reasons = @('timeout', 'cpu_limit'); Markers = @('case=cpu status=running') }
    'dynamic' = @{ Executable = 'attack_dynamic.exe'; Profile = 'strict'; Timeout = 5000; Reasons = @('exit', 'crash'); Markers = @('case=dynamic operation=policy status=active') }
}

if (-not $Cases.Count) { $Cases = @('fs-write', 'registry', 'child', 'breakaway', 'process', 'privilege', 'output', 'cpu') }
$cli = Get-BuildFile 'sandboxctl.exe'
$ping = Invoke-AttackJson -Executable $cli -Arguments @('--json', 'ping')
if ($ping.ExitCode -ne 0 -or $null -eq $ping.Result -or $ping.Result.pong -ne $true) {
    throw "SandboxRunner service is not available. Start it as administrator; ping: $($ping.Output)"
}
$payloadRoot = 'C:\ProgramData\Sandbox\payloads'
if (-not $SkipCopy) { New-Item -ItemType Directory -Force -Path $payloadRoot | Out-Null }
$deployed = @{}
$servicePid = $null

foreach ($name in $Cases) {
    $case = $definitions[$name]
    $target = Join-Path $payloadRoot $case.Executable
    if (-not $deployed.ContainsKey($case.Executable)) {
        if (-not $SkipCopy) {
            $source = Get-BuildFile $case.Executable
            Copy-Item -LiteralPath $source -Destination $target -Force
        } elseif (-not (Test-Path -LiteralPath $target)) {
            throw "$target not found; deploy it as administrator or omit -SkipCopy."
        }
        $deployed[$case.Executable] = $true
    }
    $arguments = @('--json', 'run', '--profile', $case.Profile, '--timeout-ms', [string]$case.Timeout, '--exe', $target)
    if ($name -eq 'output') { $arguments += @('--max-output-bytes', '65536') }
    if ($name -eq 'breakaway') { $arguments += @('--arg', '--breakaway') }
    if ($name -eq 'process') {
        if ($null -eq $servicePid) {
            $service = Get-Process -Name SandboxService -ErrorAction SilentlyContinue | Select-Object -First 1
            if ($null -eq $service) { throw 'SandboxService process not found; use attack_process.exe --pid 4 manually if the service runs elsewhere.' }
            $servicePid = $service.Id
        }
        $arguments += @('--arg', '--pid', '--arg', [string]$servicePid)
    }
    Write-Host "Running $name"
    $result = Invoke-AttackJson -Executable $cli -Arguments $arguments
    if ($null -eq $result.Result) { throw "$name returned no RunResult (CLI exit $($result.ExitCode)): $($result.Output)" }
    $reason = $result.Result.termination_reason
    if ($case.Reasons -notcontains $reason) {
        $hint = if ($name -eq 'dynamic') { ' For this unsigned EXE, set microsoft_only=false in the lab strict profile; do not change the production profile.' } else { '' }
        throw "$name failed: reason=$reason exit=$($result.Result.exit_code).$hint $($result.Output)"
    }
    if ($case.ContainsKey('Exit') -and $result.Result.exit_code -ne $case.Exit) {
        throw "$name returned unexpected payload exit $($result.Result.exit_code): $($result.Output)"
    }
    $stdout = if ($null -ne $result.Result.stdout -and $null -ne $result.Result.stdout.data) { [string]$result.Result.stdout.data } else { '' }
    $stderr = if ($null -ne $result.Result.stderr -and $null -ne $result.Result.stderr.data) { [string]$result.Result.stderr.data } else { '' }
    $output = $stdout + [Environment]::NewLine + $stderr
    foreach ($marker in $case.Markers) {
        if (-not $output.Contains($marker)) { throw "$name missing marker '$marker': $($result.Output)" }
    }
    if ($name -eq 'child') {
        $events = @($result.Result.security_events | Where-Object { $_.type -eq 'spawn_attempt' })
        if (-not $events.Count) { throw "child did not report a spawn_attempt security event: $($result.Output)" }
    }
    if ($name -eq 'breakaway' -and $reason -eq 'exit') {
        if ($result.Result.exit_code -ne 0 -or -not $output.Contains('case=child mode=breakaway status=blocked')) {
            throw "breakaway did not report the expected denial: $($result.Output)"
        }
    }
    if ($name -eq 'output' -and ($null -eq $result.Result.stdout -or $result.Result.stdout.truncated -ne $true)) {
        throw "output did not set stdout.truncated: $($result.Output)"
    }
    if ($name -eq 'dynamic') {
        if ($reason -eq 'exit' -and ($result.Result.exit_code -ne 0 -or -not $output.Contains('case=dynamic operation=allocation status=blocked'))) {
            throw "dynamic allocation did not report an expected denial: $($result.Output)"
        }
        if ($reason -eq 'crash' -and (@(3221225477, 3221227012) -notcontains $result.Result.exit_code -or -not $output.Contains('case=dynamic operation=execution status=attempted'))) {
            throw "dynamic execution crash was not one of the expected codes: $($result.Output)"
        }
    }
    Write-Host "${name}: reason=$reason exit=$($result.Result.exit_code)"
}
Write-Host 'Standalone attack demonstrations completed.'

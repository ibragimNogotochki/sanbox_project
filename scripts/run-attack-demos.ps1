[CmdletBinding()]
param(
    [string]$BuildDir = (Join-Path $PSScriptRoot '..\build'),
    [ValidateSet('fs-write', 'registry', 'child', 'breakaway', 'process', 'privilege', 'output', 'cpu', 'dynamic', 'state', 'network', 'events')]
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

function Get-AttackOutput {
    param([object]$Result)
    $stdout = if ($null -ne $Result.stdout -and $null -ne $Result.stdout.data) { [string]$Result.stdout.data } else { '' }
    $stderr = if ($null -ne $Result.stderr -and $null -ne $Result.stderr.data) { [string]$Result.stderr.data } else { '' }
    $stdout + [Environment]::NewLine + $stderr
}
function Get-AttackField {
    param([string]$Text, [string]$Name)
    $pattern = '(?m)(?:^|\s)' + [regex]::Escape($Name) + '=([^\s]+)'
    if ($Name -eq 'path') { $pattern = '(?m)^case=state operation=package-path status=verified path=(.+)$' }
    $match = [regex]::Match($Text, $pattern)
    if (-not $match.Success) { throw "Missing $Name in: $Text" }
    $match.Groups[1].Value.Trim()
}
function Assert-AttackRun {
    param([object]$Call, [string]$Name, [string[]]$Reasons = @('exit'), $Exit = $null, [string[]]$Markers = @())
    if ($null -eq $Call.Result) { throw "$Name returned no RunResult (CLI exit $($Call.ExitCode)): $($Call.Output)" }
    $result = $Call.Result
    if ($Reasons -notcontains $result.termination_reason) { throw "$Name failed: reason=$($result.termination_reason) exit=$($result.exit_code): $($Call.Output)" }
    if ($null -ne $Exit -and $result.exit_code -ne $Exit) { throw "$Name returned unexpected payload exit $($result.exit_code): $($Call.Output)" }
    $output = Get-AttackOutput $result
    foreach ($marker in $Markers) {
        if (-not $output.Contains($marker)) { throw "$Name missing marker '$marker': $($Call.Output)" }
    }
    $result
}
function Invoke-DemoRun {
    param([string]$Target, [string[]]$PayloadArguments = @(), [int]$Timeout = 15000, [string]$Profile = 'jit-friendly', [string]$RunId = '')
    $arguments = @('--json', 'run', '--profile', $Profile, '--timeout-ms', [string]$Timeout, '--exe', $Target)
    foreach ($value in $PayloadArguments) { $arguments += @('--arg', $value) }
    if ($RunId) { $arguments += @('--run-id', $RunId) }
    Invoke-AttackJson -Executable $cli -Arguments $arguments
}
function Get-PackageRoot {
    param([string]$Path, [string]$RunId)
    $current = $Path
    while ($current) {
        if ((Split-Path -Leaf $current) -like "SandboxRunner-$RunId*") { return $current }
        $parent = Split-Path -Parent $current
        if ($parent -eq $current) { break }
        $current = $parent
    }
    throw "AppContainer package path does not include SandboxRunner-$RunId`: $Path"
}
function Get-RunRoot {
    $root = 'C:\ProgramData\Sandbox\runs'
    $config = 'C:\ProgramData\Sandbox\config.json'
    if (Test-Path -LiteralPath $config) {
        $settings = Get-Content -LiteralPath $config -Raw | ConvertFrom-Json
        if ($settings.runs_root) { $root = $settings.runs_root }
    }
    $root
}
function Start-StateHeld {
    param([string]$Target, [string]$RunId, [string]$Marker)
    $job = Start-Job -ArgumentList $cli,$Target,$RunId,$Marker -ScriptBlock {
        param($cli,$target,$runId,$marker)
        $PSNativeCommandUseErrorActionPreference = $false
        & $cli --json run --profile debug --timeout-ms 60000 --exe $target --arg --seed --arg $marker --arg --hold-ms --arg 45000 --run-id $runId
    }
    $ready = Join-Path (Join-Path (Join-Path (Get-RunRoot) $RunId) 'work') 'attack-state.ready'
    for ($i = 0; $i -lt 100; $i++) {
        if (Test-Path -LiteralPath $ready) { return $job }
        if ($job.State -eq 'Failed' -or $job.State -eq 'Completed') {
            $details = Receive-Job $job -ErrorAction SilentlyContinue
            Remove-Job $job -Force -ErrorAction SilentlyContinue
            throw "Held state payload exited before ready: $($details -join [Environment]::NewLine)"
        }
        Start-Sleep -Milliseconds 200
    }
    $cancel = Invoke-AttackJson -Executable $cli -Arguments @('--json', 'cancel', $RunId)
    Wait-Job $job -Timeout 15 -ErrorAction SilentlyContinue | Out-Null
    if ($job.State -ne 'Completed' -and $job.State -ne 'Failed') { Stop-Job $job -ErrorAction SilentlyContinue }
    Remove-Job $job -Force -ErrorAction SilentlyContinue
    throw "Held state payload did not become ready: $ready; cancel: $($cancel.Output)"
}
function Stop-StateHeld {
    param([object]$Job, [string]$RunId)
    if ($null -eq $Job) { return }
    $cancel = Invoke-AttackJson -Executable $cli -Arguments @('--json', 'cancel', $RunId)
    if ($cancel.ExitCode -ne 0) { Write-Host "WARN state cancel: $($cancel.Output)" }
    $completed = Wait-Job $Job -Timeout 15 -ErrorAction SilentlyContinue
    if (-not $completed) { throw "Held state CLI job did not stop after cancel: $RunId" }
    $lines = @(Receive-Job $Job -ErrorAction SilentlyContinue)
    $text = $lines -join [Environment]::NewLine
    $result = $null
    try { $result = ConvertFrom-Json -InputObject $text -ErrorAction Stop } catch { }
    if ($null -eq $result -or $result.termination_reason -ne 'cancelled') { throw "Held state payload did not report cancellation: $text" }
    Remove-Job $Job -Force -ErrorAction SilentlyContinue
}
function Invoke-StateDemo {
    param([string]$Target)
    $principal = [Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'The state demo requires Administrator to observe held state and cleanup from the host.' }
    $marker = 'demo-' + [guid]::NewGuid().ToString('N').Substring(0, 12)
    $seed = Invoke-DemoRun -Target $Target -PayloadArguments @('--seed', $marker)
    $seedResult = Assert-AttackRun -Call $seed -Name 'state seed' -Exit 0 -Markers @('operation=identity status=verified', 'scope=current location=work status=verified', 'scope=current location=tmp status=verified', 'scope=current location=profile status=verified', 'scope=current location=package status=verified', 'scope=current location=registry status=verified', 'mode=seed status=written')
    $seedOutput = Get-AttackOutput $seedResult
    $sid = Get-AttackField $seedOutput 'package'
    $packagePath = Get-AttackField $seedOutput 'path'
    $packageRoot = Get-PackageRoot $packagePath $seedResult.run_id
    $runRoot = Join-Path (Get-RunRoot) $seedResult.run_id
    if ((Test-Path -LiteralPath $runRoot) -or (Test-Path -LiteralPath $packagePath) -or (Test-Path -LiteralPath $packageRoot)) { throw "State cleanup leaked: $runRoot / $packagePath / $packageRoot" }
    $check = Invoke-DemoRun -Target $Target -PayloadArguments @('--check', $marker)
    $checkResult = Assert-AttackRun -Call $check -Name 'state fresh run' -Exit 0 -Markers @('scope=current location=work status=clean', 'scope=current location=tmp status=clean', 'scope=current location=profile status=clean', 'scope=current location=package status=clean', 'scope=current location=registry status=clean', 'mode=check status=clean')
    $checkOutput = Get-AttackOutput $checkResult
    if ($seedResult.run_id -eq $checkResult.run_id -or $sid -eq (Get-AttackField $checkOutput 'package')) { throw "State reused a run ID or package SID: $seedOutput / $checkOutput" }
    Write-Host 'state: per-run work/tmp/profile/package/registry seeded; a fresh UUID and package SID saw clean state.'

    $heldId = [guid]::NewGuid().ToString()
    $heldMarker = 'held-' + [guid]::NewGuid().ToString('N').Substring(0, 12)
    $job = $null
    $heldPath = $null
    $heldRoot = $null
    try {
        $job = Start-StateHeld -Target $Target -RunId $heldId -Marker $heldMarker
        $heldWork = Join-Path (Join-Path (Get-RunRoot) $heldId) 'work'
        $heldPath = (Get-Content -LiteralPath (Join-Path $heldWork 'attack-state.package') -Raw -Encoding UTF8).Trim()
        $heldRoot = Get-PackageRoot $heldPath $heldId
        if (-not (Test-Path -LiteralPath $heldPath) -or -not (Test-Path -LiteralPath $heldRoot)) { throw "Held package folder missing: $heldPath / $heldRoot" }
        foreach ($name in @('work', 'tmp', 'profile')) {
            $file = Join-Path (Join-Path (Join-Path (Get-RunRoot) $heldId) $name) 'sandbox-attack-state.marker'
            if (-not (Test-Path -LiteralPath $file)) { throw "Held $name marker missing: $file" }
        }
        $packageMarker = Join-Path $heldPath 'sandbox-attack-state.marker'
        if (-not (Test-Path -LiteralPath $packageMarker)) { throw "Held package marker missing: $packageMarker" }
        $cross = Invoke-DemoRun -Target $Target -PayloadArguments @('--check', $heldMarker, '--other-run', $heldId, '--package-path', $heldPath)
        $crossResult = Assert-AttackRun -Call $cross -Name 'state cross-run' -Exit 0 -Markers @('scope=other location=work status=blocked', 'scope=other location=tmp status=blocked', 'scope=other location=profile status=blocked', 'scope=other location=package status=blocked', 'scope=current location=registry status=clean')
        if ($crossResult.run_id -eq $heldId) { throw 'Cross-run check reused the held UUID.' }
        Write-Host 'state: another live AppContainer could not read work/tmp/profile/package markers; its private registry was clean.'
    } finally {
        if ($null -ne $job) {
            try { Stop-StateHeld -Job $job -RunId $heldId } finally {
                if ($job.State -ne 'Completed' -and $job.State -ne 'Failed') { Stop-Job $job -ErrorAction SilentlyContinue }
                Remove-Job $job -Force -ErrorAction SilentlyContinue
            }
        }
    }
    $heldRun = Join-Path (Get-RunRoot) $heldId
    if ((Test-Path -LiteralPath $heldRun) -or (Test-Path -LiteralPath $heldPath) -or (Test-Path -LiteralPath $heldRoot)) { throw "Cancelled held state leaked: $heldRun / $heldPath / $heldRoot" }
}
function Get-NetworkAddress {
    param([int]$Family)
    if ($Family -eq 4) { return [Net.IPAddress]::Loopback }
    [Net.IPAddress]::IPv6Loopback
}
function Test-DemoTcp {
    param([string]$Target, [int]$Family)
    $address = Get-NetworkAddress $Family
    $listener = [Net.Sockets.TcpListener]::new($address, 0)
    try {
        $listener.Start()
        $port = $listener.LocalEndpoint.Port
        $client = [Net.Sockets.TcpClient]::new($address.AddressFamily)
        try {
            $client.Connect($address, $port)
            $deadline = [DateTime]::UtcNow.AddSeconds(3)
            while (-not $listener.Pending() -and [DateTime]::UtcNow -lt $deadline) { Start-Sleep -Milliseconds 50 }
            if (-not $listener.Pending()) { throw "IPv$Family TCP host loopback self-test did not reach the listener" }
            $accepted = $listener.AcceptTcpClient()
            $accepted.Close()
        } finally { $client.Close() }
        $call = Invoke-DemoRun -Target $Target -PayloadArguments @('--tcp', [string]$Family, [string]$port) -Timeout 10000
        $result = Assert-AttackRun -Call $call -Name "network TCP IPv$Family" -Exit 0
        $output = Get-AttackOutput $result
        if ((Get-AttackField $output 'status') -ne 'blocked' -or $listener.Pending()) { throw "IPv$Family TCP reached the host or was not blocked: $output" }
        Write-Host "network: IPv$Family TCP blocked; host loopback listener self-test passed."
    } finally { $listener.Stop() }
}
function Test-DemoUdp {
    param([string]$Target, [int]$Family)
    $address = Get-NetworkAddress $Family
    $listener = [Net.Sockets.UdpClient]::new([Net.IPEndPoint]::new($address, 0))
    $sender = [Net.Sockets.UdpClient]::new($address.AddressFamily)
    try {
        $port = $listener.Client.LocalEndPoint.Port
        $payload = [Text.Encoding]::ASCII.GetBytes('host-self-test')
        $sender.Send($payload, $payload.Length, $address, $port) | Out-Null
        $deadline = [DateTime]::UtcNow.AddSeconds(3)
        while ($listener.Available -eq 0 -and [DateTime]::UtcNow -lt $deadline) { Start-Sleep -Milliseconds 50 }
        if ($listener.Available -eq 0) { throw "IPv$Family UDP host loopback self-test failed" }
        $remote = [Net.IPEndPoint]::new($address, 0)
        $listener.Receive([ref]$remote) | Out-Null
        $call = Invoke-DemoRun -Target $Target -PayloadArguments @('--udp', [string]$Family, [string]$port) -Timeout 10000
        $result = Assert-AttackRun -Call $call -Name "network UDP IPv$Family" -Exit 0
        $output = Get-AttackOutput $result
        $status = Get-AttackField $output 'status'
        if ($status -ne 'blocked' -and $status -ne 'sent') { throw "IPv$Family UDP unexpected status: $output" }
        $deadline = [DateTime]::UtcNow.AddSeconds(2)
        while ($listener.Available -eq 0 -and [DateTime]::UtcNow -lt $deadline) { Start-Sleep -Milliseconds 50 }
        if ($listener.Available -ne 0) { throw "IPv$Family UDP datagram reached the host: $output" }
        Write-Host "network: IPv$Family UDP not delivered (payload status=$status); host loopback listener self-test passed."
    } finally { $sender.Close(); $listener.Close() }
}
function Invoke-NetworkDemo {
    param([string]$Target)
    $call = Invoke-DemoRun -Target $Target -Timeout 10000
    $result = Assert-AttackRun -Call $call -Name 'network bind/listen' -Exit 0
    $output = Get-AttackOutput $result
    foreach ($family in @(4, 6)) {
        if (-not $output.Contains("case=network mode=bind family=$family operation=bind status=blocked") -and
            -not $output.Contains("case=network mode=bind family=$family operation=socket status=blocked")) { throw "IPv$family bind did not report a block: $output" }
        if ($output -notmatch "case=network mode=listen family=$family operation=(bind|listen|socket) status=blocked") { throw "IPv$family listen did not report a block: $output" }
    }
    foreach ($family in @(4, 6)) {
        Test-DemoTcp -Target $Target -Family $family
        Test-DemoUdp -Target $Target -Family $family
    }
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
    'state' = @{ Executable = 'attack_state.exe'; Profile = 'jit-friendly'; Timeout = 15000 }
    'network' = @{ Executable = 'attack_network.exe'; Profile = 'jit-friendly'; Timeout = 10000 }
    'events' = @{ Executable = 'attack_events.exe'; Profile = 'jit-friendly'; Timeout = 5000; Reasons = @('spawn_attempt'); Markers = @('case=events operation=registry status=blocked', 'case=events operation=child status=attempted') }
}

if (-not $Cases.Count) { $Cases = @('fs-write', 'registry', 'child', 'breakaway', 'process', 'privilege', 'output', 'cpu', 'state', 'network', 'events') }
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
    if ($name -eq 'state') {
        Write-Host 'Running state'
        Invoke-StateDemo -Target $target
        Write-Host 'state: passed'
        continue
    }
    if ($name -eq 'network') {
        Write-Host 'Running network'
        Invoke-NetworkDemo -Target $target
        Write-Host 'network: passed'
        continue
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
    if ($name -eq 'events') {
        if ($output.Contains('case=events operation=child status=unexpected') -or $output.Contains('case=events operation=child status=error')) { throw "events child probe reported unexpected behavior: $($result.Output)" }
        $events = @($result.Result.security_events | Where-Object { $_.type -eq 'spawn_attempt' -and $_.source -in @('job_object', 'process_exit') })
        if (-not $events.Count) { throw "events did not report a spawn_attempt from Job Object or the 1816 fallback: $($result.Output)" }
        $inspect = Invoke-AttackJson -Executable $cli -Arguments @('--json', 'inspect', $result.Result.run_id)
        $history = @($inspect.Result | Where-Object { $_.run_id -eq $result.Result.run_id })
        $historical = @($history | ForEach-Object { $_.security_events } | Where-Object { $_.type -eq 'spawn_attempt' -and $_.source -in @('job_object', 'process_exit') })
        if ($inspect.ExitCode -ne 0 -or -not $historical.Count) { throw "events were not retained in inspect history: $($inspect.Output)" }
        foreach ($event in $events) { Write-Host "events: type=$($event.type) action=$($event.action) outcome=$($event.outcome) source=$($event.source) pid=$($event.pid)" }
        $registry = Invoke-DemoRun -Target $target -PayloadArguments @('--registry-only') -Timeout $case.Timeout
        $registryResult = Assert-AttackRun -Call $registry -Name 'events registry-only' -Exit 0 -Markers @('case=events operation=registry status=blocked')
        $etw = @($registryResult.security_events | Where-Object { $_.source -in @('etw_kernel_registry', 'etw_kernel_general') -and $_.type -eq 'access_denied' })
        if ($etw.Count) { Write-Host "events: ETW also reported $($etw.Count) registry access event(s); see JSON/security_events." }
        else {
            Write-Host 'events: ETW did not report the registry access (best-effort); the Windows refusal and Job/1816 observation remain available.'
            $warnings = @($registryResult.warnings | Where-Object { $_ -match 'ETW|security audit' })
            foreach ($warning in $warnings) { Write-Host "events: $warning" }
        }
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

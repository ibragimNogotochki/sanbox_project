#requires -Version 5.1
param(
    [string]$BuildDir = (Join-Path $PSScriptRoot '..\build'),
    [string]$ReportPath = (Join-Path $PSScriptRoot '..\artifacts\windows-isolation.json'),
    [switch]$ConfirmDisposableVM,
    [switch]$CrashService
)
$ErrorActionPreference = 'Stop'
if (-not $ConfirmDisposableVM) { throw 'This script is VM-only. Create a snapshot, then pass -ConfirmDisposableVM.' }
$principal = [Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Run Windows isolation acceptance as Administrator (WFP enumeration and service restart).' }

function Invoke-Native {
    param([string]$Executable, [string[]]$Arguments = @())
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
    [pscustomobject]@{ ExitCode = $code; Output = ($lines -join [Environment]::NewLine); Lines = $lines }
}
function Get-Json {
    param([string]$Text)
    if (-not $Text.Trim()) { return $null }
    try { return ConvertFrom-Json -InputObject $Text -ErrorAction Stop } catch {
        foreach ($line in ($Text -split '\r?\n')) {
            if ($line.Trim().StartsWith('{')) {
                try { return ConvertFrom-Json -InputObject $line.Trim() -ErrorAction Stop } catch { }
            }
        }
    }
    return $null
}
function Get-BuildFile {
    param([string]$Name)
    $direct = Join-Path $BuildDir $Name
    if (Test-Path $direct) { return $direct }
    $release = Join-Path (Join-Path $BuildDir 'Release') $Name
    if (Test-Path $release) { return $release }
    throw "$Name not found under $BuildDir (build with SANDBOX_BUILD_TESTS=ON)."
}
function Write-Report {
    $directory = Split-Path -Parent $ReportPath
    if ($directory -and -not (Test-Path $directory)) { New-Item -ItemType Directory -Path $directory -Force | Out-Null }
    $report.finished_utc = [DateTime]::UtcNow.ToString('o')
    $report.status = if ($script:failures -eq 0) { 'passed' } else { 'failed' }
    $report | ConvertTo-Json -Depth 10 | Set-Content -LiteralPath $ReportPath -Encoding UTF8
}
function Invoke-Case {
    param([string]$Name, [scriptblock]$Body)
    $started = [DateTime]::UtcNow
    $case = [ordered]@{ name = $Name; status = 'passed'; started_utc = $started.ToString('o'); details = @() }
    try {
        $value = & $Body
        if ($null -ne $value) { $case.details = @($value) }
        Write-Host "PASS $Name"
    } catch {
        $script:failures++
        $case.status = 'failed'
        $case.error = $_.Exception.Message
        Write-Host "FAIL $Name`: $($_.Exception.Message)"
        if ($env:GITHUB_ACTIONS) {
            $message = "$Name`: $($_.Exception.Message)" -replace '%', '%25' -replace '\r', '%0D' -replace '\n', '%0A'
            Write-Host "::error::Windows isolation $message"
        }
    }
    $case.elapsed_ms = [int]([DateTime]::UtcNow - $started).TotalMilliseconds
    $report.cases.Add([pscustomobject]$case)
    Write-Report
    return $case.status -eq 'passed'
}
function Get-Run {
    param([string]$Mode, [string[]]$Values = @(), [string]$RunId = '')
    $arguments = @('--json', 'run', '--profile', 'jit-friendly', '--timeout-ms', '15000', '--exe', $target, '--arg', $Mode)
    foreach ($value in $Values) { $arguments += @('--arg', $value) }
    if ($RunId) { $arguments += @('--run-id', $RunId) }
    $call = Invoke-Native -Executable $cli -Arguments $arguments
    $result = Get-Json $call.Output
    if ($call.ExitCode -ne 0 -or $null -eq $result -or $result.termination_reason -ne 'exit' -or $result.exit_code -ne 0) {
        throw "$Mode failed (CLI exit $($call.ExitCode)): $($call.Output)"
    }
    return $result
}
function Get-Field {
    param([string]$Text, [string]$Name)
    $pattern = '(?m)(?:^|\s)' + [regex]::Escape($Name) + '=([^\s]+)'
    if ($Name -eq 'package_path' -or $Name -eq 'known_path') { $pattern = '(?m)^' + [regex]::Escape($Name) + '=(.+)$' }
    $match = [regex]::Match($Text, $pattern)
    if (-not $match.Success) { throw "Missing $Name in: $Text" }
    return $match.Groups[1].Value.Trim()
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
function Get-IdentityProcesses {
    @(Get-Process -IncludeUserName -ErrorAction SilentlyContinue | Where-Object {
        $_.UserName -and (($_.UserName -split '\\')[-1] -ieq $identity)
    })
}
function Get-Wfp {
    param([string]$RunId)
    $call = Invoke-Native -Executable $probe -Arguments @('wfp-count', $RunId)
    if ($call.ExitCode -ne 0) { throw "wfp-count failed (exit $($call.ExitCode)): $($call.Output)" }
    [pscustomobject]@{ filters = [int](Get-Field $call.Output 'filters'); sublayers = [int](Get-Field $call.Output 'sublayers') }
}
function Wait-WfpClean {
    param([string]$RunId)
    for ($i = 0; $i -lt 30; $i++) {
        $counts = Get-Wfp $RunId
        if ($counts.filters -eq 0 -and $counts.sublayers -eq 0) { return $counts }
        Start-Sleep -Milliseconds 300
    }
    throw "WFP leaked for $RunId`: filters=$($counts.filters) sublayers=$($counts.sublayers)"
}
function Wait-Ping {
    $last = $null
    for ($i = 0; $i -lt 50; $i++) {
        $last = Invoke-Native -Executable $cli -Arguments @('--json', 'ping')
        $json = Get-Json $last.Output
        if ($last.ExitCode -eq 0 -and $null -ne $json -and $json.pong -eq $true) { return }
        Start-Sleep -Milliseconds 200
    }
    throw "Service did not become ready: $($last.Output)"
}
function Restart-Service {
    for ($i = 0; $i -lt 50; $i++) {
        $status = Get-Service -Name SandboxRunner -ErrorAction SilentlyContinue
        if ($null -ne $status -and $status.Status -eq 'Stopped') { break }
        Start-Sleep -Milliseconds 200
    }
    $start = Invoke-Native -Executable $service -Arguments @('--start')
    if ($start.ExitCode -ne 0) { throw "Service restart failed: $($start.Output)" }
    Wait-Ping
}
function Start-Held {
    param([string]$RunId, [string]$Marker)
    $job = Start-Job -ArgumentList $cli,$target,$RunId,$Marker -ScriptBlock {
        param($cli,$target,$RunId,$Marker)
        $PSNativeCommandUseErrorActionPreference = $false
        & $cli --json run --profile debug --timeout-ms 60000 --exe $target --arg state-hold --arg $Marker --arg 45000 --run-id $RunId
    }
    $ready = Join-Path (Join-Path (Join-Path $root 'runs') $RunId) 'work\ready'
    for ($i = 0; $i -lt 100; $i++) {
        if (Test-Path $ready) { return $job }
        if ($job.State -eq 'Failed' -or $job.State -eq 'Completed') {
            $details = Receive-Job $job -ErrorAction SilentlyContinue
            Remove-Job $job -Force -ErrorAction SilentlyContinue
            throw "Held payload exited before ready: $($details -join [Environment]::NewLine)"
        }
        Start-Sleep -Milliseconds 200
    }
    Stop-Job $job -ErrorAction SilentlyContinue
    Remove-Job $job -Force -ErrorAction SilentlyContinue
    throw "Held payload did not become ready: $ready"
}
function Stop-Held {
    param([object]$Job, [string]$RunId)
    if ($null -eq $Job) { return }
    $cancel = Invoke-Native -Executable $cli -Arguments @('--json', 'cancel', $RunId)
    if ($cancel.ExitCode -ne 0) { Write-Host "WARN cancel: $($cancel.Output)" }
    $completed = Wait-Job $Job -Timeout 15 -ErrorAction SilentlyContinue
    if ($null -eq $completed) {
        Stop-Job $Job -ErrorAction SilentlyContinue
        throw "Held CLI job did not stop after cancel: $RunId"
    }
    $lines = @(Receive-Job $Job -ErrorAction SilentlyContinue)
    $result = Get-Json ($lines -join [Environment]::NewLine)
    if ($null -eq $result -or $result.termination_reason -ne 'cancelled') {
        throw "Held payload did not report cancellation: $($lines -join [Environment]::NewLine)"
    }
    Remove-Job $Job -Force -ErrorAction SilentlyContinue
}
function Get-Address {
    param([int]$Family)
    if ($Family -eq 4) { return [Net.IPAddress]::Loopback }
    return [Net.IPAddress]::IPv6Loopback
}
function Test-Tcp {
    param([int]$Family)
    $listener = [Net.Sockets.TcpListener]::new((Get-Address $Family), 0)
    try {
        $listener.Start()
        $port = $listener.LocalEndpoint.Port
        $client = [Net.Sockets.TcpClient]::new((Get-Address $Family).AddressFamily)
        try {
            $client.Connect((Get-Address $Family), $port)
            $deadline = [DateTime]::UtcNow.AddSeconds(3)
            while (-not $listener.Pending() -and [DateTime]::UtcNow -lt $deadline) { Start-Sleep -Milliseconds 50 }
            if (-not $listener.Pending()) { throw "IPv$Family TCP host loopback self-test did not reach listener" }
            $accepted = $listener.AcceptTcpClient()
            $accepted.Close()
        } finally { $client.Close() }
        $result = Get-Run 'network-tcp' @([string]$Family, [string]$port)
        $stdout = $result.stdout.data
        if ((Get-Field $stdout 'result') -ne 'blocked' -or $listener.Pending()) { throw "TCP IPv$Family not blocked: $stdout" }
        return "IPv$Family TCP blocked (host loopback self-test passed): $stdout"
    } finally { $listener.Stop() }
}
function Test-Udp {
    param([int]$Family)
    $endpoint = [Net.IPEndPoint]::new((Get-Address $Family), 0)
    $listener = [Net.Sockets.UdpClient]::new($endpoint)
    $sender = [Net.Sockets.UdpClient]::new((Get-Address $Family).AddressFamily)
    try {
        $port = $listener.Client.LocalEndPoint.Port
        $payload = [Text.Encoding]::ASCII.GetBytes('host-self-test')
        $sender.Send($payload, $payload.Length, (Get-Address $Family), $port) | Out-Null
        $deadline = [DateTime]::UtcNow.AddSeconds(3)
        while ($listener.Available -eq 0 -and [DateTime]::UtcNow -lt $deadline) { Start-Sleep -Milliseconds 50 }
        if ($listener.Available -eq 0) { throw "IPv$Family UDP host loopback self-test failed" }
        $remote = [Net.IPEndPoint]::new((Get-Address $Family), 0)
        $listener.Receive([ref]$remote) | Out-Null
        $native = Invoke-Native -Executable $probe -Arguments @('network-udp', [string]$Family, [string]$port)
        if ($native.ExitCode -ne 0 -or (Get-Field $native.Output 'result') -ne 'sent' -or (Get-Field $native.Output 'code') -ne '0') {
            throw "IPv$Family UDP native host loopback self-test failed: $($native.Output)"
        }
        $deadline = [DateTime]::UtcNow.AddSeconds(3)
        while ($listener.Available -eq 0 -and [DateTime]::UtcNow -lt $deadline) { Start-Sleep -Milliseconds 50 }
        if ($listener.Available -eq 0) { throw "IPv$Family UDP native host loopback datagram did not reach listener" }
        $listener.Receive([ref]$remote) | Out-Null
        $result = Get-Run 'network-udp' @([string]$Family, [string]$port)
        $stdout = $result.stdout.data
        $status = Get-Field $stdout 'result'
        if ($status -ne 'blocked' -and $status -ne 'sent') { throw "UDP IPv$Family unexpected: $stdout" }
        $deadline = [DateTime]::UtcNow.AddSeconds(2)
        while ($listener.Available -eq 0 -and [DateTime]::UtcNow -lt $deadline) { Start-Sleep -Milliseconds 50 }
        if ($listener.Available -ne 0) { throw "UDP IPv$Family datagram reached host: $stdout" }
        return "IPv$Family UDP not delivered (host loopback self-test passed): $stdout"
    } finally { $sender.Close(); $listener.Close() }
}

$root = 'C:\ProgramData\Sandbox'
$identity = 'sbx_user'
$configPath = Join-Path $root 'config.json'
if (Test-Path $configPath) {
    $config = Get-Content $configPath -Raw | ConvertFrom-Json
    if ($config.identity) { $identity = $config.identity.ToLowerInvariant() }
}
$cli = Get-BuildFile 'sandboxctl.exe'
$service = Get-BuildFile 'SandboxService.exe'
$probe = Get-BuildFile 'sandbox_isolation.exe'
$payloadRoot = Join-Path $root 'payloads'
$target = Join-Path $payloadRoot 'sandbox_isolation.exe'
$script:failures = 0
$report = [ordered]@{ started_utc = [DateTime]::UtcNow.ToString('o'); os = [Environment]::OSVersion.VersionString; crash_service = [bool]$CrashService; cases = [Collections.Generic.List[object]]::new() }
$heldJob = $null
$heldId = [guid]::NewGuid().ToString()
$heldMarker = 'hold-' + [guid]::NewGuid().ToString('N').Substring(0, 12)
$heldPackagePath = ''
$heldPackageRoot = ''
$firstSid = ''
$firstPackagePath = ''
$firstPackageRoot = ''
$crashId = ''
$crashPackagePath = ''
$crashPackageRoot = ''
$crashJob = $null
try {
    Invoke-Case 'service-ready' { Wait-Ping } | Out-Null
    Invoke-Case 'copy-probe' {
        New-Item -ItemType Directory -Path $payloadRoot -Force | Out-Null
        Copy-Item $probe $target -Force
        'Copied sandbox_isolation.exe to the administrator-controlled whitelist.'
    } | Out-Null
    Invoke-Case 'appcontainer-token' {
        $result = Get-Run 'identity'
        $stdout = $result.stdout.data
        if ((Get-Field $stdout 'appcontainer') -ne '1' -or (Get-Field $stdout 'integrity') -ne '4096' -or (Get-Field $stdout 'capabilities') -ne '0') { throw "Unexpected token: $stdout" }
        $sid = Get-Field $stdout 'package'
        if ($sid -notmatch '^S-1-15-2-') { throw "Invalid package SID: $stdout" }
        $user = Get-Field $stdout 'user'
        $expected = [Security.Principal.NTAccount]::new("$env:COMPUTERNAME\$identity").Translate([Security.Principal.SecurityIdentifier]).Value
        if ($user -ne $expected) { throw "Payload identity mismatch: expected $expected got $user" }
        $stdout
    } | Out-Null
    $written = Invoke-Case 'state-write' {
        $marker = 'state-' + [guid]::NewGuid().ToString('N').Substring(0, 12)
        $script:stateMarker = $marker
        $result = Get-Run 'state-write' @($marker)
        $stdout = $result.stdout.data
        if ($stdout -notmatch 'state=written') { throw "State write failed: $stdout" }
        $script:firstSid = Get-Field $stdout 'package'
        $derived = Invoke-Native -Executable $probe -Arguments @('package-sid', $result.run_id)
        if ($derived.ExitCode -ne 0 -or (Get-Field $derived.Output 'package') -ne $script:firstSid) { throw "Package SID mismatch: $($derived.Output) / $stdout" }
        $script:firstPackagePath = Get-Field $stdout 'package_path'
        $script:firstPackageRoot = Get-PackageRoot $script:firstPackagePath $result.run_id
        if ((Test-Path $script:firstPackagePath) -or (Test-Path $script:firstPackageRoot)) { throw "Package folder leaked after normal cleanup: $script:firstPackagePath / $script:firstPackageRoot" }
        $markerPath = Join-Path (Join-Path (Join-Path $root 'state') $identity) $result.run_id
        if (Test-Path $markerPath) { throw "State marker leaked: $markerPath" }
        $stdout
    }
    if ($written) {
        Invoke-Case 'state-read-new-run' {
            $result = Get-Run 'state-read' @($script:stateMarker)
            $stdout = $result.stdout.data
            $sid = Get-Field $stdout 'package'
            if ($stdout -notmatch 'state=clean' -or $sid -eq $script:firstSid) { throw "State reused across launches: $stdout" }
            $stdout
        } | Out-Null
    }
    foreach ($family in @(4, 6)) {
        Invoke-Case "network-tcp-ipv$family" { Test-Tcp $family } | Out-Null
        Invoke-Case "network-udp-ipv$family" { Test-Udp $family } | Out-Null
        Invoke-Case "network-bind-ipv$family" {
            $result = Get-Run 'network-bind' @([string]$family)
            $stdout = $result.stdout.data
            if ((Get-Field $stdout 'result') -ne 'blocked') { throw "Bind IPv$family not blocked: $stdout" }
            $stdout
        } | Out-Null
        Invoke-Case "network-listen-ipv$family" {
            $result = Get-Run 'network-listen' @([string]$family)
            $stdout = $result.stdout.data
            if ((Get-Field $stdout 'result') -ne 'blocked') { throw "Listen IPv$family not blocked: $stdout" }
            $stdout
        } | Out-Null
    }
    $held = Invoke-Case 'held-state' {
        $script:heldJob = Start-Held $heldId $heldMarker
        $packageFile = Join-Path (Join-Path (Join-Path $root 'runs') $heldId) 'work\package-path.txt'
        $script:heldPackagePath = (Get-Content $packageFile -Raw -Encoding UTF8).Trim()
        $script:heldPackageRoot = Get-PackageRoot $script:heldPackagePath $heldId
        if (-not (Test-Path $script:heldPackagePath) -or -not (Test-Path $script:heldPackageRoot)) { throw "Held package folder missing: $script:heldPackagePath / $script:heldPackageRoot" }
        $owned = @(Get-IdentityProcesses | Where-Object { $_.ProcessName -ieq 'sandbox_isolation' })
        if ($owned.Count -eq 0) { throw "Held probe was not observed under $identity" }
        'Held run ready; work/tmp/profile markers exist while another AppContainer runs.'
    }
    if ($held) {
        Invoke-Case 'wfp-active' {
            $counts = Get-Wfp $heldId
            if ($counts.filters -ne 8 -or $counts.sublayers -ne 1) { throw "Expected 8 filters and 1 sublayer; got $($counts | ConvertTo-Json -Compress)" }
            $counts
        } | Out-Null
        Invoke-Case 'cross-run-state' {
            $result = Get-Run 'state-cross' @($heldId, $heldMarker, $script:heldPackagePath)
            $stdout = $result.stdout.data
            if ($stdout -notmatch 'location=registry' -or $stdout -match 'cross=leaked') { throw "Cross-run state failed: $stdout" }
            $stdout
        } | Out-Null
        Invoke-Case 'held-cancel-and-cleanup' {
            Stop-Held $script:heldJob $heldId
            $script:heldJob = $null
            $counts = Wait-WfpClean $heldId
            $path = Join-Path (Join-Path $root 'runs') $heldId
            if (Test-Path $path) { throw "Held run directory leaked: $path" }
            if ((Test-Path $script:heldPackagePath) -or (Test-Path $script:heldPackageRoot)) { throw "Held package folder leaked: $script:heldPackagePath / $script:heldPackageRoot" }
            $counts
        } | Out-Null
    }
    if ($CrashService) {
        $crashId = [guid]::NewGuid().ToString()
        $crashMarker = 'crash-' + [guid]::NewGuid().ToString('N').Substring(0, 12)
        $crashed = Invoke-Case 'crash-held-state' {
            $script:crashJob = Start-Held $crashId $crashMarker
            $counts = Get-Wfp $crashId
            if ($counts.filters -ne 8 -or $counts.sublayers -ne 1) { throw "Crash setup: expected 8 filters and 1 sublayer" }
            $path = Join-Path (Join-Path (Join-Path $root 'runs') $crashId) 'profile\profile.marker'
            if (-not (Test-Path $path)) { throw "Crash setup: profile marker missing" }
            $packageFile = Join-Path (Join-Path (Join-Path $root 'runs') $crashId) 'work\package-path.txt'
            $script:crashPackagePath = (Get-Content $packageFile -Raw -Encoding UTF8).Trim()
            $script:crashPackageRoot = Get-PackageRoot $script:crashPackagePath $crashId
            if (-not (Test-Path $script:crashPackagePath) -or -not (Test-Path $script:crashPackageRoot)) { throw "Crash setup: package folder missing: $script:crashPackagePath / $script:crashPackageRoot" }
            $serviceProcess = Get-Process SandboxService -ErrorAction Stop
            Stop-Process -Id $serviceProcess.Id -Force
            $counts
        }
        if ($crashed) {
            Invoke-Case 'crash-dynamic-wfp-cleanup' { Wait-WfpClean $crashId } | Out-Null
            Invoke-Case 'crash-service-restart-state-cleanup' {
                Restart-Service
                $path = Join-Path (Join-Path $root 'runs') $crashId
                $markerPath = Join-Path (Join-Path (Join-Path $root 'state') $identity) $crashId
                if ((Test-Path $path) -or (Test-Path $markerPath) -or (Test-Path $script:crashPackagePath) -or (Test-Path $script:crashPackageRoot)) { throw "Crash leaked run directory, state marker or package folder: $path / $markerPath / $script:crashPackagePath / $script:crashPackageRoot" }
                $owned = @(Get-IdentityProcesses)
                if ($owned.Count -ne 0) { throw "Crash leaked $($owned.Count) process(es) for $identity" }
                $counts = Wait-WfpClean $crashId
                $counts
            } | Out-Null
        }
    }
    Invoke-Case 'identity-processes-clean' {
        $owned = @(Get-IdentityProcesses)
        if ($owned.Count -ne 0) { throw "$($owned.Count) process(es) still running for $identity" }
        "No processes remain for $identity."
    } | Out-Null
} finally {
    if ($heldJob) {
        Invoke-Native -Executable $cli -Arguments @('--json', 'cancel', $heldId) | Out-Null
        Stop-Job $heldJob -ErrorAction SilentlyContinue; Remove-Job $heldJob -Force -ErrorAction SilentlyContinue
    }
    if ($crashJob) {
        Invoke-Native -Executable $cli -Arguments @('--json', 'cancel', $crashId) | Out-Null
        Stop-Job $crashJob -ErrorAction SilentlyContinue; Remove-Job $crashJob -Force -ErrorAction SilentlyContinue
    }
    Write-Report
}
if ($script:failures -ne 0) {
    $details = @($report.cases | Where-Object { $_.status -eq 'failed' } | ForEach-Object { "$($_.name): $($_.error)" }) -join ' | '
    throw "Windows isolation acceptance failed ($script:failures case(s)); see $ReportPath. $details"
}
Write-Host "Windows isolation acceptance passed; report: $ReportPath"

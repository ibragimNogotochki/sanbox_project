#requires -Version 5.1
param(
    [string]$BuildDir = (Join-Path $PSScriptRoot '..\build'),
    [int]$Runs = 500,
    [int]$Crashes = 200,
    [string]$ReportPath = (Join-Path $PSScriptRoot '..\artifacts\windows-stability.json'),
    [switch]$ConfirmDisposableVM,
    [switch]$CrashService,
    [switch]$RestartService
)
$ErrorActionPreference = 'Stop'
if (-not $ConfirmDisposableVM) { throw 'This script is VM-only. Create a snapshot, then pass -ConfirmDisposableVM.' }
if ($Runs -lt 1 -or $Crashes -lt 0 -or ($CrashService -and $Crashes -lt 1)) { throw 'Runs must be positive; Crashes must be positive when -CrashService is set.' }
if ($Crashes -gt 0 -and -not $CrashService) { throw 'Crashes were requested; pass -CrashService explicitly in the disposable VM, or set -Crashes 0 for runs-only.' }
function Get-BuildFile {
    param([string]$Name, [switch]$Optional)
    $direct = Join-Path $BuildDir $Name
    if (Test-Path $direct) { return $direct }
    $release = Join-Path (Join-Path $BuildDir 'Release') $Name
    if (Test-Path $release) { return $release }
    if ($Optional) { return $null }
    throw "$Name not found under $BuildDir (build with SANDBOX_BUILD_TESTS=ON)."
}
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
    [pscustomobject]@{ ExitCode = $code; Output = ($lines -join [Environment]::NewLine) }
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
function Write-Report {
    $directory = Split-Path -Parent $ReportPath
    if ($directory -and -not (Test-Path $directory)) { New-Item -ItemType Directory -Path $directory -Force | Out-Null }
    $report.finished_utc = [DateTime]::UtcNow.ToString('o')
    $report | ConvertTo-Json -Depth 10 | Set-Content -LiteralPath $ReportPath -Encoding UTF8
}
function Get-Usage {
    $process = Get-Process SandboxService -ErrorAction Stop
    [ordered]@{ pid = $process.Id; rss = $process.WorkingSet64; private_bytes = $process.PrivateMemorySize64; handles = $process.HandleCount; threads = $process.Threads.Count; virtual_bytes = $process.VirtualMemorySize64 }
}
function Write-MemoryDiagnostics {
    if (-not $memoryDiagnostics -or $script:memoryReported) { return }
    $script:memoryReported = $true
    try {
        $log = Join-Path $root 'sandbox.log'
        $lines = @()
        if (Test-Path $log) { $lines = @(Select-String -LiteralPath $log -Pattern 'MEMORY(?:-AGG)? n=') }
        if ($lines.Count) {
            $directory = Split-Path -Parent $ReportPath
            if ($directory -and -not (Test-Path $directory)) { New-Item -ItemType Directory -Path $directory -Force | Out-Null }
            $lines | ForEach-Object { $_.Line } | Set-Content -LiteralPath (Join-Path $directory 'windows-memory.log') -Encoding UTF8
            foreach ($line in $lines) { Write-Host $line.Line }
            if ($env:GITHUB_ACTIONS) {
                $ends = @(); $phases = @(); $virtuals = @(); $regionSamples = @(); $etw = ''; $traceStatus = ''; $traceBuffers = ''; $traceEvents = ''; $lastHeap = ''; $lastRegions = ''; $lastDeltas = ''
                foreach ($line in $lines) {
                    if ($line.Line -match 'MEMORY-AGG n=(\d+) phase=finished deltas=(\S+)') { $lastDeltas = "$($Matches[1]):$($Matches[2])" }
                    if ($line.Line -match 'MEMORY n=(\d+) phase=([a-z-]+) rss=(\d+) private=(\d+) handles=(\d+) memory_error=(\d+) virtual=(\S+) heaps=0:(\d+)/(\d+)') {
                        $n = $Matches[1]; $phase = $Matches[2]; $rss = $Matches[3]; $private = $Matches[4]; $handles = $Matches[5]; $heap = $Matches[8]; $blocks = $Matches[9]
                        $value = "${n}:${phase}=$rss/$private/$handles/$heap/$blocks"
                        if ($n -in @('5', '6', '105', '205', '305', '405', '505') -and $phase -eq 'end') { $ends += $value }
                        if ($n -in @('6', '105', '505')) { $phases += $value }
                        if ($n -in @('5', '6', '105', '205', '305', '405', '505') -and $phase -eq 'end' -and $line.Line -match 'virtual=([^; ]+)(?:;regions=([^ ]+))?') {
                            $virtuals += "${n}:$($Matches[1])"
                            if ($n -in @('5', '105', '305', '505')) { $regionSamples += "${n}:$($Matches[2])" }
                            if ($n -eq '505') { $lastRegions = $Matches[2] }
                        }
                        if ($n -eq '505' -and $phase -eq 'end') {
                            if ($line.Line -match 'heaps=(\S+)') { $lastHeap = $Matches[1] }
                            if ($line.Line -match 'mitigation=(\d+) mitigation_tdh=(\d+) registry=(\d+) registry_tdh=(\d+) file_start=(\d+) file_end=(\d+) file_tdh=(\d+) general=(\d+) general_tdh=(\d+)') {
                                $etw = "$($Matches[1])/$($Matches[2])/$($Matches[3])/$($Matches[4])/$($Matches[5])/$($Matches[6])/$($Matches[7])/$($Matches[8])/$($Matches[9])"
                            }
                            if ($line.Line -match 'trace_state=(\d+) trace_flush_code=(\d+) trace_flush_calls=(\d+) trace_flush_errors=(\d+) trace_buffers_written=(\d+)') {
                                $traceStatus = "$($Matches[1])/$($Matches[2])/$($Matches[3])/$($Matches[4])"
                                $traceBuffers = $Matches[5]
                            }
                            if ($line.Line -match ' event=(\d+)') { $traceEvents = $Matches[1] }
                        }
                    }
                }
                if ($ends.Count) { Write-Host "::notice::stability memory checkpoints (rss/private/handles/heap/blocks): $($ends -join ', ') ETW=$etw trace=$traceStatus buffers=$traceBuffers events=$traceEvents virtual=$($virtuals -join ',')" }
                if ($phases.Count) { Write-Host "::notice::stability memory phases (rss/private/handles/heap/blocks): $($phases -join ', ')" }
                if ($lastHeap) { Write-Host "::notice::stability memory final heap: $lastHeap regions=$lastRegions" }
                if ($regionSamples.Count) { Write-Host "::notice::stability memory virtual regions: $($regionSamples -join '; ')" }
                if ($lastDeltas) { Write-Host "::notice::stability memory allocation deltas (samples/rss/private/positive/negative/max/min): $lastDeltas" }
            }
        }
        if ($env:GITHUB_ACTIONS) {
            $markerPresent = Test-Path $memoryMarker
            Write-Host "::notice::stability memory diagnostics: marker=$markerPresent samples=$($lines.Count)"
        }
    } catch { Write-Warning "Memory diagnostics could not be collected: $($_.Exception.Message)" }
}
function Get-IdentityProcesses {
    @(Get-Process -IncludeUserName -ErrorAction SilentlyContinue | Where-Object {
        $_.UserName -and (($_.UserName -split '\\')[-1] -ieq $identity)
    })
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
function Get-Wfp {
    param([string]$RunId)
    $call = Invoke-Native -Executable $probe -Arguments @('wfp-count', $RunId)
    if ($call.ExitCode -ne 0) { throw "wfp-count failed: $($call.Output)" }
    $filters = [regex]::Match($call.Output, 'filters=(\d+)')
    $sublayers = [regex]::Match($call.Output, 'sublayers=(\d+)')
    if (-not $filters.Success -or -not $sublayers.Success) { throw "Invalid WFP output: $($call.Output)" }
    [pscustomobject]@{ filters = [int]$filters.Groups[1].Value; sublayers = [int]$sublayers.Groups[1].Value }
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
function Wait-Ping {
    $last = $null
    for ($i = 0; $i -lt 75; $i++) {
        $last = Invoke-Native -Executable $cli -Arguments @('--json', 'ping')
        $json = Get-Json $last.Output
        if ($last.ExitCode -eq 0 -and $null -ne $json -and $json.pong -eq $true) { return }
        Start-Sleep -Milliseconds 200
    }
    throw "Service did not become ready after crash: $($last.Output)"
}
function Wait-Cleanup {
    param([string]$RunId, [int]$PayloadPid, [string]$PackagePath)
    $path = Join-Path (Join-Path $root 'runs') $RunId
    $marker = Join-Path (Join-Path (Join-Path $root 'state') $identity) $RunId
    $packageRoot = Get-PackageRoot $PackagePath $RunId
    for ($i = 0; $i -lt 50; $i++) {
        $exists = Get-Process -Id $PayloadPid -ErrorAction SilentlyContinue
        if ($null -ne $exists -and $exists.ProcessName -ne 'sandbox_payload') { $exists = $null }
        $pathExists = Test-Path $path
        $markerExists = Test-Path $marker
        $packageExists = (Test-Path $PackagePath) -or (Test-Path $packageRoot)
        $wfp = if ($probe) { Get-Wfp $RunId } else { $null }
        $owned = @(Get-IdentityProcesses)
        if ($null -eq $exists -and $owned.Count -eq 0 -and -not $pathExists -and -not $markerExists -and -not $packageExists -and ($null -eq $wfp -or ($wfp.filters -eq 0 -and $wfp.sublayers -eq 0))) { return }
        Start-Sleep -Milliseconds 200
    }
    throw "Crash cleanup leaked: pid=$PayloadPid process=$($null -ne $exists) owned=$($owned.Count) run=$pathExists marker=$markerExists package=$packageExists wfp=$($wfp | ConvertTo-Json -Compress)"
}

$cli = Get-BuildFile 'sandboxctl.exe'
$service = Get-BuildFile 'SandboxService.exe'
$payload = Get-BuildFile 'sandbox_payload.exe'
$probe = Get-BuildFile 'sandbox_isolation.exe' -Optional
$root = 'C:\ProgramData\Sandbox'
$identity = 'sbx_user'
$configPath = Join-Path $root 'config.json'
if (Test-Path $configPath) {
    $config = Get-Content $configPath -Raw | ConvertFrom-Json
    if ($config.identity) { $identity = $config.identity.ToLowerInvariant() }
}
$payloadRoot = Join-Path $root 'payloads'
$target = Join-Path $payloadRoot 'sandbox_payload.exe'
$report = [ordered]@{ started_utc = [DateTime]::UtcNow.ToString('o'); requested_runs = $Runs; requested_crashes = $Crashes; completed_runs = 0; completed_crashes = 0; crash_service = [bool]$CrashService; restart_service = [bool]$RestartService; samples = @(); status = 'running' }
$memoryDiagnostics = $env:SANDBOX_MEMORY_DIAGNOSTICS -eq '1'
$traceDisabled = $memoryDiagnostics -and ($env:SANDBOX_MEMORY_DIAGNOSTICS_NO_ETW -eq '1' -or $env:SANDBOX_MEMORY_DIAGNOSTICS_NO_ETW -eq 'true')
$memoryMarker = Join-Path $root 'memory-diagnostics.enabled'
$traceMarker = Join-Path $root 'trace-diagnostics.disabled'
$script:memoryReported = $false
$job = $null
try {
    if (-not $traceDisabled) { Remove-Item -LiteralPath $traceMarker -Force -ErrorAction SilentlyContinue }
    if ($memoryDiagnostics) {
        New-Item -ItemType Directory -Force -Path $root | Out-Null
        New-Item -ItemType File -Force -Path $memoryMarker | Out-Null
        if ($traceDisabled) {
            New-Item -ItemType File -Force -Path $traceMarker | Out-Null
            Write-Host '::notice::stability memory diagnosis: ETW disabled only for this stability stage'
        }
    }
    if ($RestartService) {
        $running = Get-Service -Name SandboxRunner -ErrorAction SilentlyContinue
        if ($null -ne $running -and $running.Status -ne 'Stopped') { Stop-Service -Name SandboxRunner -Force -ErrorAction Stop }
        Restart-Service
    }
    New-Item -ItemType Directory -Force -Path $payloadRoot | Out-Null
    Copy-Item $payload $target -Force
    if ($CrashService -and -not $probe) { throw 'sandbox_isolation.exe is required to verify WFP cleanup during crash acceptance.' }
    for ($i = 0; $i -lt 5; $i++) {
        $warm = Invoke-Native -Executable $cli -Arguments @('--json', 'run', '--profile', 'jit-friendly', '--exe', $target, '--arg', 'exit42')
        if ($warm.ExitCode -ne 42) { throw "Warmup $i failed: $($warm.Output)" }
    }
    $report.baseline = Get-Usage
    if ($report.baseline.rss -le 0 -or $report.baseline.handles -le 0) { throw 'Invalid baseline RSS/handle count.' }
    for ($i = 0; $i -lt $Runs; $i++) {
        $call = Invoke-Native -Executable $cli -Arguments @('--json', 'run', '--profile', 'jit-friendly', '--exe', $target, '--arg', 'exit42')
        $result = Get-Json $call.Output
        if ($call.ExitCode -ne 42 -or $null -eq $result -or $result.termination_reason -ne 'exit') { throw "Run $i failed (CLI exit $($call.ExitCode)): $($call.Output)" }
        $report.completed_runs++
        if (($i + 1) % 100 -eq 0) {
            $sample = Get-Usage
            $sample.runs = $i + 1
            $report.samples += $sample
            Write-Host "Completed $($i + 1)/$Runs runs: $($sample | ConvertTo-Json -Compress)"
            Write-Report
        }
    }
    $report.after_runs = Get-Usage
    if ($report.after_runs.pid -ne $report.baseline.pid) { throw "SandboxService restarted unexpectedly during the run phase: baseline PID $($report.baseline.pid), after PID $($report.after_runs.pid)." }
    $report.growth = [ordered]@{
        rss_percent = [math]::Round((($report.after_runs.rss - $report.baseline.rss) / [double]$report.baseline.rss) * 100, 2)
        handles_percent = [math]::Round((($report.after_runs.handles - $report.baseline.handles) / [double]$report.baseline.handles) * 100, 2)
    }
    Write-Host ($report.growth | ConvertTo-Json -Compress)
    if ($env:GITHUB_ACTIONS) {
        Write-Host "::notice::stability memory: baseline pid=$($report.baseline.pid) rss=$($report.baseline.rss) private=$($report.baseline.private_bytes) handles=$($report.baseline.handles); after pid=$($report.after_runs.pid) rss=$($report.after_runs.rss) private=$($report.after_runs.private_bytes) handles=$($report.after_runs.handles); growth rss=$($report.growth.rss_percent)% handles=$($report.growth.handles_percent)%"
    }
    Write-MemoryDiagnostics
    if ($report.growth.rss_percent -gt 5 -or $report.growth.handles_percent -gt 5) {
        $samples = ($report.samples | ForEach-Object { "$($_.runs):$($_.rss)/$($_.private_bytes)" }) -join ','
        throw "RSS/handle growth exceeded 5%: baseline pid=$($report.baseline.pid) rss=$($report.baseline.rss) private=$($report.baseline.private_bytes) handles=$($report.baseline.handles) threads=$($report.baseline.threads); after pid=$($report.after_runs.pid) rss=$($report.after_runs.rss) private=$($report.after_runs.private_bytes) handles=$($report.after_runs.handles) threads=$($report.after_runs.threads); growth rss=$($report.growth.rss_percent)% handles=$($report.growth.handles_percent)%; rss/private samples=$samples."
    }
    if ($memoryDiagnostics) { Remove-Item -LiteralPath $memoryMarker -Force -ErrorAction SilentlyContinue }
    if ($CrashService) {
        for ($i = 0; $i -lt $Crashes; $i++) {
            $id = [guid]::NewGuid().ToString()
            $job = Start-Job -ArgumentList $cli,$target,$id -ScriptBlock {
                param($cli,$target,$id)
                $PSNativeCommandUseErrorActionPreference = $false
                & $cli --json run --profile debug --timeout-ms 60000 --exe $target --arg hold --arg 45000 --run-id $id
            }
            $ready = Join-Path (Join-Path (Join-Path $root 'runs') $id) 'work\ready'
            $payloadPid = 0
            for ($attempt = 0; $attempt -lt 100; $attempt++) {
                if (Test-Path $ready) {
                    $text = Get-Content $ready -Raw -ErrorAction SilentlyContinue
                    if ($text -and [int]::TryParse($text.Trim(), [ref]$payloadPid) -and $payloadPid -gt 0) { break }
                }
                if ($job.State -eq 'Failed' -or $job.State -eq 'Completed') {
                    $details = Receive-Job $job -ErrorAction SilentlyContinue
                    throw "Crash $i did not start a payload: $($details -join [Environment]::NewLine)"
                }
                Start-Sleep -Milliseconds 200
            }
            if ($payloadPid -le 0) { throw "Crash $i did not observe a running payload: $id" }
            $owned = @(Get-IdentityProcesses | Where-Object { $_.Id -eq $payloadPid })
            if ($owned.Count -ne 1) { throw "Crash ${i}: payload PID $payloadPid was not observed under $identity" }
            $packageFile = Join-Path (Join-Path (Join-Path $root 'runs') $id) 'work\package-path.txt'
            $packagePath = (Get-Content $packageFile -Raw -Encoding UTF8).Trim()
            $packageRoot = Get-PackageRoot $packagePath $id
            if (-not (Test-Path $packagePath) -or -not (Test-Path $packageRoot)) { throw "Crash ${i}: package folder missing: $packagePath / $packageRoot" }
            $wfp = Get-Wfp $id
            if ($wfp.filters -ne 8 -or $wfp.sublayers -ne 1) { throw "Crash ${i}: expected 8 WFP filters and 1 sublayer; got $($wfp | ConvertTo-Json -Compress)" }
            $running = Get-Process SandboxService -ErrorAction Stop
            Stop-Process -Id $running.Id -Force
            Restart-Service
            Wait-Cleanup $id $payloadPid $packagePath
            Stop-Job $job -ErrorAction SilentlyContinue
            Remove-Job $job -Force -ErrorAction SilentlyContinue
            $job = $null
            $report.completed_crashes++
            if (($i + 1) % 25 -eq 0) { Write-Host "Completed $($i + 1)/$Crashes service crashes"; Write-Report }
        }
    }
    $leftRuns = @(Get-ChildItem (Join-Path $root 'runs') -Force -ErrorAction SilentlyContinue)
    $leftState = @(Get-ChildItem (Join-Path (Join-Path $root 'state') $identity) -Force -ErrorAction SilentlyContinue)
    $leftPayloads = @(Get-Process sandbox_payload -ErrorAction SilentlyContinue)
    $leftOwned = @(Get-IdentityProcesses)
    $report.final = [ordered]@{ run_entries = $leftRuns.Count; state_entries = $leftState.Count; payload_processes = $leftPayloads.Count; identity_processes = $leftOwned.Count; identity = $identity }
    if ($leftRuns.Count -ne 0 -or $leftState.Count -ne 0 -or $leftPayloads.Count -ne 0 -or $leftOwned.Count -ne 0) { throw "Stability leaked resources: $($report.final | ConvertTo-Json -Compress)" }
    $report.status = 'passed'
} catch {
    $report.status = 'failed'
    $report.error = $_.Exception.Message
    throw
} finally {
    if ($job) { Stop-Job $job -ErrorAction SilentlyContinue; Remove-Job $job -Force -ErrorAction SilentlyContinue }
    if ($memoryDiagnostics) {
        Write-MemoryDiagnostics
        Remove-Item -LiteralPath $memoryMarker -Force -ErrorAction SilentlyContinue
    }
    if ($traceDisabled) { Remove-Item -LiteralPath $traceMarker -Force -ErrorAction SilentlyContinue }
    Write-Report
}
Write-Host "Stability checks completed; report: $ReportPath"

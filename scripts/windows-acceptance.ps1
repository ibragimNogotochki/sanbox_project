#requires -Version 5.1
param(
    [string]$BuildDir = (Join-Path $PSScriptRoot '..\build'),
    [string]$ArtifactsDir = (Join-Path $PSScriptRoot '..\artifacts'),
    [int]$Runs = 500,
    [int]$Crashes = 200,
    [switch]$Setup,
    [switch]$SkipStability,
    [switch]$SkipClientSmoke,
    [switch]$SkipAttacks,
    [switch]$LabStrict,
    [switch]$ConfirmDisposableVM
)
$ErrorActionPreference = 'Stop'
if (-not $ConfirmDisposableVM) { throw 'Windows acceptance is VM-only. Create a snapshot, then pass -ConfirmDisposableVM.' }
if ($Runs -lt 1 -or $Crashes -lt 0) { throw 'Runs must be positive and Crashes cannot be negative.' }
if (-not (Test-Path $ArtifactsDir)) { New-Item -ItemType Directory -Path $ArtifactsDir -Force | Out-Null }
$ArtifactsDir = (Resolve-Path $ArtifactsDir).Path
$reportPath = Join-Path $ArtifactsDir 'windows-acceptance.json'
$report = [ordered]@{ started_utc = [DateTime]::UtcNow.ToString('o'); os = [Environment]::OSVersion.VersionString; stages = [Collections.Generic.List[object]]::new(); conditional = @(); status = 'running' }
function Write-Report {
    $report.finished_utc = [DateTime]::UtcNow.ToString('o')
    $report | ConvertTo-Json -Depth 12 | Set-Content -LiteralPath $reportPath -Encoding UTF8
}
function Get-StageParameters {
    param([string]$Name, [hashtable]$Options)
    # Script parameters must be splatted by name. An array would pass '-BuildDir' and
    # '-ConfirmDisposableVM' as literal positional values, not as parameter names.
    $parameters = @{ BuildDir = $Options.BuildDir; ConfirmDisposableVM = $Options.ConfirmDisposableVM }
    switch ($Name) {
        'smoke' {
            if ($Options.Setup) { $parameters.Setup = $true }
            if (-not $Options.SkipClientSmoke) { $parameters.RequireClientSmoke = $true }
            if (-not $Options.SkipAttacks) { $parameters.Attacks = $true }
        }
        'isolation' {
            $parameters.ReportPath = Join-Path $Options.ArtifactsDir 'windows-isolation.json'
            if ($Options.Crashes -gt 0 -and -not $Options.SkipStability) { $parameters.CrashService = $true }
        }
        'attack-demos' { $parameters.Cases = @('fs-write', 'registry', 'child', 'breakaway', 'process', 'privilege', 'output', 'cpu') }
        'attack-demos-new' { $parameters.Cases = @('state', 'network', 'events') }
        'conditional-A8' { $parameters.Cases = @('dynamic') }
        'stability' {
            $parameters.Runs = [int]$Options.Runs
            $parameters.Crashes = [int]$Options.Crashes
            $parameters.ReportPath = Join-Path $Options.ArtifactsDir 'windows-stability.json'
            if ($Options.Crashes -gt 0) { $parameters.CrashService = $true }
        }
        default { throw "Unknown acceptance stage: $Name" }
    }
    return $parameters
}
function Invoke-Stage {
    param([string]$Name, [string]$Script, [hashtable]$Parameters = @{})
    $entry = [ordered]@{ name = $Name; status = 'passed'; started_utc = [DateTime]::UtcNow.ToString('o'); log = "$Name.log" }
    $log = Join-Path $ArtifactsDir $entry.log
    $global:LASTEXITCODE = 0
    try {
        # Keep stage output in the log and console, not in the function's success stream.
        # Otherwise a failed stage returns an array (logs plus $false), which is truthy.
        & $Script @Parameters *>&1 | Tee-Object -FilePath $log | Out-Host
        if ($LASTEXITCODE -ne 0 -and $null -ne $LASTEXITCODE) { throw "$Name exited $LASTEXITCODE" }
    } catch {
        $entry.status = 'failed'
        $entry.error = $_.Exception.Message
        Write-Host "FAIL $Name`: $($_.Exception.Message)"
        if ($env:GITHUB_ACTIONS) {
            $message = "$Name`: $($_.Exception.Message)" -replace '%', '%25' -replace '\r', '%0D' -replace '\n', '%0A'
            Write-Host "::error::Windows acceptance $message"
        }
    }
    $entry.finished_utc = [DateTime]::UtcNow.ToString('o')
    $report.stages.Add([pscustomobject]$entry)
    Write-Report
    return $entry.status -eq 'passed'
}
function Add-Skipped {
    param([string]$Name, [string]$Reason)
    $report.stages.Add([pscustomobject]@{ name = $Name; status = 'skipped'; reason = $Reason })
}
$stageOptions = @{
    BuildDir = $BuildDir; ArtifactsDir = $ArtifactsDir; Runs = $Runs; Crashes = $Crashes
    Setup = [bool]$Setup; SkipStability = [bool]$SkipStability; SkipClientSmoke = [bool]$SkipClientSmoke
    SkipAttacks = [bool]$SkipAttacks; ConfirmDisposableVM = [bool]$ConfirmDisposableVM
}
$script:failed = $false
try {
    foreach ($stageFile in @('windows-smoke.ps1', 'windows-isolation.ps1', 'run-attack-demos.ps1', 'windows-stability.ps1')) {
        $stagePath = Join-Path $PSScriptRoot $stageFile
        $tokens = $null
        $parseErrors = $null
        [System.Management.Automation.Language.Parser]::ParseFile($stagePath, [ref]$tokens, [ref]$parseErrors) | Out-Null
        if ($parseErrors.Count) {
            $details = @($parseErrors | ForEach-Object { "$($_.Extent.StartLineNumber):$($_.Extent.StartColumnNumber) $($_.Message)" }) -join '; '
            throw "PowerShell syntax error in ${stageFile}: $details"
        }
    }
    $smoke = Get-StageParameters -Name 'smoke' -Options $stageOptions
    $smokePassed = Invoke-Stage -Name 'smoke' -Script (Join-Path $PSScriptRoot 'windows-smoke.ps1') -Parameters $smoke
    if (-not $smokePassed) { $script:failed = $true }
    $isolation = Get-StageParameters -Name 'isolation' -Options $stageOptions
    $isolationPassed = Invoke-Stage -Name 'isolation' -Script (Join-Path $PSScriptRoot 'windows-isolation.ps1') -Parameters $isolation
    if (-not $isolationPassed) { $script:failed = $true }
    if (-not $SkipAttacks) {
        $demos = Get-StageParameters -Name 'attack-demos' -Options $stageOptions
        $demosPassed = Invoke-Stage -Name 'attack-demos' -Script (Join-Path $PSScriptRoot 'run-attack-demos.ps1') -Parameters $demos
        if (-not $demosPassed) { $script:failed = $true }
    } else { Add-Skipped 'attack-demos' 'Explicitly skipped with -SkipAttacks.' }
    if ($LabStrict) {
        $dynamic = Get-StageParameters -Name 'conditional-A8' -Options $stageOptions
        $dynamicPassed = Invoke-Stage -Name 'conditional-A8' -Script (Join-Path $PSScriptRoot 'run-attack-demos.ps1') -Parameters $dynamic
        $report.conditional += [pscustomobject]@{ case = 'A8'; status = if ($dynamicPassed) { 'passed' } else { 'failed' }; prerequisite = 'Lab strict with microsoft_only=false; unsigned EXE must be admitted.' }
        if (-not $dynamicPassed) { $script:failed = $true }
    } else {
        $report.conditional += [pscustomobject]@{ case = 'A8'; status = 'skipped'; prerequisite = 'Lab strict with microsoft_only=false; pass -LabStrict only in that disposable VM.' }
    }
    $report.conditional += [pscustomobject]@{ case = 'A9'; status = 'skipped'; prerequisite = 'Microsoft-signed host or explicit test-signing arrangement; unsigned helper is rejected before main by default strict.' }
    if (-not $SkipStability) {
        $stability = Get-StageParameters -Name 'stability' -Options $stageOptions
        $stabilityPassed = Invoke-Stage -Name 'stability' -Script (Join-Path $PSScriptRoot 'windows-stability.ps1') -Parameters $stability
        if (-not $stabilityPassed) { $script:failed = $true }
    } else { Add-Skipped 'stability' 'Explicitly skipped with -SkipStability.' }
    if (-not $SkipAttacks) {
        # Keep the state/network/event demonstrations after the memory baseline: the held AppContainer and
        # concurrent inspect/cancel exercise additional service state that should not warm the stability run.
        $newDemos = Get-StageParameters -Name 'attack-demos-new' -Options $stageOptions
        $newDemosPassed = Invoke-Stage -Name 'attack-demos-new' -Script (Join-Path $PSScriptRoot 'run-attack-demos.ps1') -Parameters $newDemos
        if (-not $newDemosPassed) { $script:failed = $true }
    } else { Add-Skipped 'attack-demos-new' 'Explicitly skipped with -SkipAttacks.' }
    $report.status = if ($script:failed) { 'failed' } else { 'passed' }
} catch {
    $report.status = 'failed'
    $report.error = $_.Exception.Message
    throw
} finally {
    $serviceLog = 'C:\ProgramData\Sandbox\sandbox.log'
    if (Test-Path $serviceLog) { Copy-Item $serviceLog (Join-Path $ArtifactsDir 'sandbox.log') -Force -ErrorAction SilentlyContinue }
    Write-Report
}
if ($script:failed) {
    $failures = @($report.stages | Where-Object { $_.status -eq 'failed' } | ForEach-Object { "$($_.name): $($_.error)" })
    $details = if ($failures.Count) { ' ' + ($failures -join ' | ') } else { '' }
    throw "Windows acceptance failed; see $reportPath.$details"
}
Write-Host "Windows acceptance passed; report: $reportPath"

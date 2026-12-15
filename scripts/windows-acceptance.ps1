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
function Invoke-Stage {
    param([string]$Name, [string]$Script, [string[]]$Arguments = @())
    $entry = [ordered]@{ name = $Name; status = 'passed'; started_utc = [DateTime]::UtcNow.ToString('o'); log = "$Name.log" }
    $log = Join-Path $ArtifactsDir $entry.log
    $global:LASTEXITCODE = 0
    try {
        & $Script @Arguments *>&1 | Tee-Object -FilePath $log
        if ($LASTEXITCODE -ne 0 -and $null -ne $LASTEXITCODE) { throw "$Name exited $LASTEXITCODE" }
    } catch {
        $entry.status = 'failed'
        $entry.error = $_.Exception.Message
        Write-Host "FAIL $Name`: $($_.Exception.Message)"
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
$script:failed = $false
try {
    $smoke = @('-BuildDir', $BuildDir, '-ConfirmDisposableVM')
    if ($Setup) { $smoke += '-Setup' }
    if (-not $SkipClientSmoke) { $smoke += '-RequireClientSmoke' }
    if (-not $SkipAttacks) { $smoke += '-Attacks' }
    $smokePassed = Invoke-Stage 'smoke' (Join-Path $PSScriptRoot 'windows-smoke.ps1') $smoke
    if (-not $smokePassed) { $script:failed = $true }
    $isolation = @('-BuildDir', $BuildDir, '-ReportPath', (Join-Path $ArtifactsDir 'windows-isolation.json'), '-ConfirmDisposableVM')
    if ($Crashes -gt 0 -and -not $SkipStability) { $isolation += '-CrashService' }
    $isolationPassed = Invoke-Stage 'isolation' (Join-Path $PSScriptRoot 'windows-isolation.ps1') $isolation
    if (-not $isolationPassed) { $script:failed = $true }
    if (-not $SkipAttacks) {
        $demosPassed = Invoke-Stage 'attack-demos' (Join-Path $PSScriptRoot 'run-attack-demos.ps1') @('-BuildDir', $BuildDir, '-ConfirmDisposableVM')
        if (-not $demosPassed) { $script:failed = $true }
    } else { Add-Skipped 'attack-demos' 'Explicitly skipped with -SkipAttacks.' }
    if ($LabStrict) {
        $dynamicPassed = Invoke-Stage 'conditional-A8' (Join-Path $PSScriptRoot 'run-attack-demos.ps1') @('-BuildDir', $BuildDir, '-Cases', 'dynamic', '-ConfirmDisposableVM')
        $report.conditional += [pscustomobject]@{ case = 'A8'; status = if ($dynamicPassed) { 'passed' } else { 'failed' }; prerequisite = 'Lab strict with microsoft_only=false; unsigned EXE must be admitted.' }
        if (-not $dynamicPassed) { $script:failed = $true }
    } else {
        $report.conditional += [pscustomobject]@{ case = 'A8'; status = 'skipped'; prerequisite = 'Lab strict with microsoft_only=false; pass -LabStrict only in that disposable VM.' }
    }
    $report.conditional += [pscustomobject]@{ case = 'A9'; status = 'skipped'; prerequisite = 'Microsoft-signed host or explicit test-signing arrangement; unsigned helper is rejected before main by default strict.' }
    if (-not $SkipStability) {
        $stability = @('-BuildDir', $BuildDir, '-Runs', [string]$Runs, '-Crashes', [string]$Crashes, '-ReportPath', (Join-Path $ArtifactsDir 'windows-stability.json'), '-ConfirmDisposableVM')
        if ($Crashes -gt 0) { $stability += '-CrashService' }
        $stabilityPassed = Invoke-Stage 'stability' (Join-Path $PSScriptRoot 'windows-stability.ps1') $stability
        if (-not $stabilityPassed) { $script:failed = $true }
    } else { Add-Skipped 'stability' 'Explicitly skipped with -SkipStability.' }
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
if ($script:failed) { throw "Windows acceptance failed; see $reportPath" }
Write-Host "Windows acceptance passed; report: $reportPath"

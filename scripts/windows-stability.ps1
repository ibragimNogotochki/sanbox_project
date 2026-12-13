param(
    [string]$BuildDir = (Join-Path $PSScriptRoot '..\build'),
    [int]$Runs = 500,
    [int]$Crashes = 200,
    [switch]$ConfirmDisposableVM,
    [switch]$CrashService
)
$ErrorActionPreference = 'Stop'
if (-not $ConfirmDisposableVM) { throw 'This script is VM-only. Create a snapshot, then pass -ConfirmDisposableVM.' }
if ($Runs -lt 1 -or $Crashes -lt 1) { throw 'Counts must be positive.' }
$cli = Join-Path $BuildDir 'sandboxctl.exe'
$service = Join-Path $BuildDir 'SandboxService.exe'
$payload = Join-Path $BuildDir 'sandbox_payload.exe'
if (-not (Test-Path $cli)) {
    $cli = Join-Path $BuildDir 'Release\sandboxctl.exe'
    $service = Join-Path $BuildDir 'Release\SandboxService.exe'
    $payload = Join-Path $BuildDir 'Release\sandbox_payload.exe'
}
if (-not (Test-Path $cli) -or -not (Test-Path $payload)) { throw 'Build the project first.' }
$root = 'C:\ProgramData\Sandbox'
$payloadRoot = Join-Path $root 'payloads'
New-Item -ItemType Directory -Force -Path $payloadRoot | Out-Null
Copy-Item $payload (Join-Path $payloadRoot 'sandbox_payload.exe') -Force
$target = Join-Path $payloadRoot 'sandbox_payload.exe'
$before = Get-Process SandboxService -ErrorAction Stop
$baseline = [ordered]@{rss = $before.WorkingSet64; handles = $before.HandleCount}
for ($i = 0; $i -lt $Runs; $i++) {
    $result = & $cli --json run --profile jit-friendly --exe $target --arg exit42 | ConvertFrom-Json
    if ($LASTEXITCODE -ne 42 -or $result.termination_reason -ne 'exit') { throw "Run $i failed: $($result | ConvertTo-Json -Compress)" }
}
$after = Get-Process SandboxService -ErrorAction Stop
$growth = [ordered]@{rss_percent = [math]::Round((($after.WorkingSet64 - $baseline.rss) / [double]$baseline.rss) * 100, 2); handles_percent = [math]::Round((($after.HandleCount - $baseline.handles) / [double]$baseline.handles) * 100, 2)}
Write-Host ($growth | ConvertTo-Json -Compress)
if ($growth.rss_percent -gt 5 -or $growth.handles_percent -gt 5) { throw 'RSS/handle growth exceeded 5%.' }
if ($CrashService) {
    for ($i = 0; $i -lt $Crashes; $i++) {
        $job = Start-Job -ArgumentList $cli,$target -ScriptBlock { param($cli,$target); & $cli --json run --profile jit-friendly --timeout-ms 300000 --exe $target --arg sleep --arg 300000 }
        $spawned = $false
        for ($attempt = 0; $attempt -lt 25; $attempt++) {
            if (Get-Process sandbox_payload -ErrorAction SilentlyContinue) { $spawned = $true; break }
            Start-Sleep -Milliseconds 200
        }
        if (-not $spawned) { throw "Crash $i did not observe a running payload." }
        $running = Get-Process SandboxService -ErrorAction Stop
        Stop-Process -Id $running.Id -Force
        Start-Sleep -Milliseconds 1000
        $orphans = @(Get-Process sandbox_payload -ErrorAction SilentlyContinue)
        if ($orphans.Count -ne 0) { throw "Crash $i left $($orphans.Count) payload processes." }
        & $service --start
        if ($LASTEXITCODE -ne 0) { throw 'Service restart failed.' }
        for ($attempt = 0; $attempt -lt 20; $attempt++) {
            try { & $cli ping | Out-Null; if ($LASTEXITCODE -eq 0) { break } } catch { }
            Start-Sleep -Milliseconds 200
        }
        $job | Remove-Job -Force
        $left = @(Get-ChildItem (Join-Path $root 'runs') -Directory -ErrorAction SilentlyContinue)
        if ($left.Count -ne 0) { throw "Crash $i left $($left.Count) run directories." }
    }
}
Write-Host 'Stability checks completed.'

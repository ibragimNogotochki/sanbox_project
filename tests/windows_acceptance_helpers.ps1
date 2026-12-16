$ErrorActionPreference = 'Stop'
$repo = Split-Path -Parent $PSScriptRoot
$scripts = Join-Path $repo 'scripts'
$tests = Join-Path $repo 'tests'
$paths = @(Get-ChildItem -LiteralPath $scripts -Filter '*.ps1' -File) + @(Get-ChildItem -LiteralPath $tests -Filter '*.ps1' -File)
foreach ($path in $paths) {
    $tokens = $null
    $parseErrors = $null
    $parsed = [System.Management.Automation.Language.Parser]::ParseFile($path.FullName, [ref]$tokens, [ref]$parseErrors)
    if ($parseErrors.Count) { throw "$($path.FullName): $($parseErrors | Out-String)" }
    # In command argument mode, an unparenthesized `Test-Path $a -or Test-Path $b`
    # parses `-or` as a cmdlet parameter. It is syntactically valid but fails at runtime.
    $bad = @($parsed.FindAll({ param($node)
        $node -is [System.Management.Automation.Language.CommandAst] -and
        $node.GetCommandName() -eq 'Test-Path' -and
        @($node.CommandElements | Where-Object { $_ -is [System.Management.Automation.Language.CommandParameterAst] -and $_.ParameterName -in @('or', 'and') }).Count -gt 0
    }, $true))
    if ($bad.Count) { throw "$($path.FullName): Test-Path must be parenthesized before -or/-and: $($bad[0].Extent.Text)" }
}
# An unbraced variable followed by a colon is a real parser error, not just a lint warning.
$invalid = '"Crash ' + '$i' + ': payload"'
$tokens = $null
$parseErrors = $null
[System.Management.Automation.Language.Parser]::ParseInput($invalid, [ref]$tokens, [ref]$parseErrors) | Out-Null
if (-not $parseErrors.Count) { throw 'PowerShell parser did not detect an invalid variable-colon interpolation.' }
$invalidPath = 'if (Test-Path ' + '$a -or Test-Path $b) {}'
$tokens = $null
$parseErrors = $null
$invalidAst = [System.Management.Automation.Language.Parser]::ParseInput($invalidPath, [ref]$tokens, [ref]$parseErrors)
$bad = @($invalidAst.FindAll({ param($node)
    $node -is [System.Management.Automation.Language.CommandAst] -and $node.GetCommandName() -eq 'Test-Path' -and
    @($node.CommandElements | Where-Object { $_ -is [System.Management.Automation.Language.CommandParameterAst] -and $_.ParameterName -in @('or', 'and') }).Count -gt 0
}, $true))
if ($parseErrors.Count -or $bad.Count -ne 1) { throw 'PowerShell AST regression did not detect -or being consumed as a Test-Path parameter.' }

$attackPath = Join-Path $scripts 'run-attack-demos.ps1'
$attackSource = Get-Content -LiteralPath $attackPath -Raw
if ($attackSource -notmatch 'ValidateSet\([^\r\n]*''state''[^\r\n]*''network''[^\r\n]*''events''' -or
    $attackSource -notmatch 'if \(-not \$Cases\.Count\) \{ \$Cases = @\([^\r\n]*''state'', ''network'', ''events''\)') {
    throw 'State, network and events must be selectable and enabled by default in the attack runner.'
}
$attackAst = [System.Management.Automation.Language.Parser]::ParseFile($attackPath, [ref]$tokens, [ref]$parseErrors)
if ($parseErrors.Count) { throw ($parseErrors | Out-String) }
foreach ($name in @('Get-AttackOutput', 'Get-AttackField', 'Assert-AttackRun', 'Invoke-StateDemo', 'Invoke-NetworkDemo')) {
    $function = $attackAst.Find({ param($node) $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq $name }, $true)
    if ($null -eq $function) { throw "$name was not found in run-attack-demos.ps1" }
    if ($name -in @('Get-AttackOutput', 'Get-AttackField', 'Assert-AttackRun')) { Invoke-Expression $function.Extent.Text }
}
$demoText = "case=state operation=identity status=verified package=S-1-15-2-123`ncase=state operation=package-path status=verified path=C:\Users\Test User\AppData\Local\Packages\SandboxRunner-demo"
$demoResult = [pscustomobject]@{ run_id = 'demo-run'; termination_reason = 'exit'; exit_code = 0; stdout = [pscustomobject]@{ data = $demoText }; stderr = [pscustomobject]@{ data = '' } }
$demoCall = [pscustomobject]@{ ExitCode = 0; Output = $demoText; Result = $demoResult }
$checked = Assert-AttackRun -Call $demoCall -Name 'mock state' -Exit 0 -Markers @('operation=identity status=verified')
if ($checked.run_id -ne $demoResult.run_id -or (Get-AttackField $demoText 'package') -ne 'S-1-15-2-123' -or
    (Get-AttackField $demoText 'path') -ne 'C:\Users\Test User\AppData\Local\Packages\SandboxRunner-demo') { throw 'Attack output/field parsing failed.' }
try { Assert-AttackRun -Call $demoCall -Name 'mock state' -Exit 1 | Out-Null; throw 'Attack assertion unexpectedly accepted a wrong exit.' } catch {
    if ($_.Exception.Message -notmatch 'unexpected payload exit') { throw }
}

$scriptPath = Join-Path $scripts 'windows-acceptance.ps1'
$acceptanceSource = Get-Content -LiteralPath $scriptPath -Raw
$classic = $acceptanceSource.IndexOf("Get-StageParameters -Name 'attack-demos' ")
$stability = $acceptanceSource.IndexOf("Get-StageParameters -Name 'stability' ")
$newDemos = $acceptanceSource.IndexOf("Get-StageParameters -Name 'attack-demos-new' ")
if ($classic -lt 0 -or $stability -le $classic -or $newDemos -le $stability) { throw 'Acceptance must run classic attacks before stability and new demonstrations after stability.' }
$tokens = $null
$parseErrors = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile($scriptPath, [ref]$tokens, [ref]$parseErrors)
if ($parseErrors.Count) { throw ($parseErrors | Out-String) }
foreach ($name in @('Get-StageParameters', 'Invoke-Stage')) {
    $function = $ast.Find({ param($node) $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq $name }, $true)
    if ($null -eq $function) { throw "$name was not found in windows-acceptance.ps1" }
    Invoke-Expression $function.Extent.Text
}

$ArtifactsDir = Join-Path ([IO.Path]::GetTempPath()) ('sandbox-acceptance-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $ArtifactsDir -Force | Out-Null
$report = [ordered]@{ stages = [Collections.Generic.List[object]]::new() }
$script:reports = 0
function Write-Report { $script:reports++ }
$mock = Join-Path $ArtifactsDir 'stage.ps1'
$noisyMock = Join-Path $ArtifactsDir 'noisy.ps1'
$failedMock = Join-Path $ArtifactsDir 'failed.ps1'
$boundPath = Join-Path $ArtifactsDir 'bound.json'
$oldBound = $env:SANDBOX_ACCEPTANCE_TEST_BOUND
$oldGithubActions = $env:GITHUB_ACTIONS
$env:SANDBOX_ACCEPTANCE_TEST_BOUND = $boundPath
Remove-Item Env:GITHUB_ACTIONS -ErrorAction SilentlyContinue
$mockContent = @'
[CmdletBinding(PositionalBinding=$false)]
param(
    [string]$BuildDir,
    [string]$ReportPath,
    [int]$Runs,
    [int]$Crashes,
    [ValidateSet('fs-write', 'registry', 'child', 'breakaway', 'process', 'privilege', 'output', 'cpu', 'dynamic', 'state', 'network', 'events')][string[]]$Cases = @(),
    [switch]$ConfirmDisposableVM,
    [switch]$Setup,
    [switch]$RequireClientSmoke,
    [switch]$Attacks,
    [switch]$CrashService,
    [switch]$RestartService
)
[ordered]@{
    BuildDir = $BuildDir; ReportPath = $ReportPath; Runs = $Runs; Crashes = $Crashes; Cases = @($Cases)
    ConfirmDisposableVM = [bool]$ConfirmDisposableVM; Setup = [bool]$Setup; RequireClientSmoke = [bool]$RequireClientSmoke
    Attacks = [bool]$Attacks; CrashService = [bool]$CrashService; RestartService = [bool]$RestartService
} | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $env:SANDBOX_ACCEPTANCE_TEST_BOUND -Encoding UTF8
'@
Set-Content -LiteralPath $mock -Value $mockContent -Encoding UTF8
$noisyContent = @'
Write-Host 'stage host output'
Write-Output 'stage success output'
'@
$failedContent = @'
Write-Host 'failing stage host output'
Write-Output 'failing stage success output'
throw 'intentional stage failure'
'@
Set-Content -LiteralPath $noisyMock -Value $noisyContent -Encoding UTF8
Set-Content -LiteralPath $failedMock -Value $failedContent -Encoding UTF8

try {
    $options = @{
        BuildDir = 'build dir with spaces'; ArtifactsDir = $ArtifactsDir; Runs = 7; Crashes = 2
        Setup = $true; SkipStability = $false; SkipClientSmoke = $false; SkipAttacks = $false; ConfirmDisposableVM = $true
    }
    $stageScripts = @{
        smoke = 'windows-smoke.ps1'; isolation = 'windows-isolation.ps1'; 'attack-demos' = 'run-attack-demos.ps1'
        'conditional-A8' = 'run-attack-demos.ps1'; stability = 'windows-stability.ps1'; 'attack-demos-new' = 'run-attack-demos.ps1'
    }
    foreach ($stage in @('smoke', 'isolation', 'attack-demos', 'conditional-A8', 'stability', 'attack-demos-new')) {
        $parameters = Get-StageParameters -Name $stage -Options $options
        if ($parameters -isnot [hashtable]) { throw "$stage parameters are not a named splatting table" }
        if ($parameters.BuildDir -ne $options.BuildDir -or $parameters.ConfirmDisposableVM -ne $true) { throw "$stage lost common parameters" }
        $stageAst = [System.Management.Automation.Language.Parser]::ParseFile((Join-Path $scripts $stageScripts[$stage]), [ref]$tokens, [ref]$parseErrors)
        $stageNames = @($stageAst.ParamBlock.Parameters | ForEach-Object { $_.Name.VariablePath.UserPath })
        foreach ($key in $parameters.Keys) {
            if ($stageNames -notcontains $key) { throw "$stage forwards unknown parameter $key to $($stageScripts[$stage])" }
        }
        $ok = Invoke-Stage -Name $stage -Script $mock -Parameters $parameters
        if ($ok -isnot [bool] -or -not $ok) { throw "$stage failed or returned non-boolean output: $($report.stages[-1] | ConvertTo-Json -Compress)" }
        $bound = Get-Content -LiteralPath $boundPath -Raw | ConvertFrom-Json
        if ($bound.BuildDir -ne $options.BuildDir -or $bound.ConfirmDisposableVM -ne $true) { throw "$stage did not bind named parameters: $($bound | ConvertTo-Json -Compress)" }
        switch ($stage) {
            'smoke' { if (-not $bound.Setup -or -not $bound.RequireClientSmoke -or -not $bound.Attacks) { throw 'Smoke switches were not forwarded' } }
            'isolation' { if (-not $bound.CrashService -or $bound.ReportPath -ne (Join-Path $ArtifactsDir 'windows-isolation.json')) { throw 'Isolation parameters were not forwarded' } }
            'attack-demos' { if (($bound.Cases -join ',') -ne 'fs-write,registry,child,breakaway,process,privilege,output,cpu') { throw 'Classic attack cases were not preserved separately' } }
            'conditional-A8' { if ($bound.Cases.Count -ne 1 -or $bound.Cases[0] -ne 'dynamic') { throw 'Conditional A8 case was not forwarded' } }
            'stability' { if ($bound.Runs -ne 7 -or $bound.Crashes -ne 2 -or -not $bound.CrashService -or -not $bound.RestartService -or $bound.ReportPath -ne (Join-Path $ArtifactsDir 'windows-stability.json')) { throw 'Stability parameters were not forwarded' } }
            'attack-demos-new' { if (($bound.Cases -join ',') -ne 'state,network,events') { throw 'New attack cases were not forwarded separately' } }
        }
    }
    $options.Setup = $false
    $options.SkipClientSmoke = $true
    $options.SkipAttacks = $true
    $options.SkipStability = $true
    $options.Crashes = 0
    $smoke = Get-StageParameters -Name 'smoke' -Options $options
    $isolation = Get-StageParameters -Name 'isolation' -Options $options
    $stability = Get-StageParameters -Name 'stability' -Options $options
    if ($smoke.ContainsKey('Setup') -or $smoke.ContainsKey('RequireClientSmoke') -or $smoke.ContainsKey('Attacks')) { throw 'Disabled smoke switches were forwarded' }
    if ($isolation.ContainsKey('CrashService') -or $stability.ContainsKey('CrashService')) { throw 'Disabled crash switches were forwarded' }
    if ($script:reports -ne 6) { throw "Expected six stage reports; got $script:reports" }
    $noisy = Invoke-Stage -Name 'noisy' -Script $noisyMock
    if ($noisy -isnot [bool] -or -not $noisy) { throw 'Successful stage output leaked into its return value.' }
    $log = Get-Content -LiteralPath (Join-Path $ArtifactsDir 'noisy.log') -Raw
    if ($log -notmatch 'stage host output' -or $log -notmatch 'stage success output') { throw 'Stage output was not logged.' }
    $failed = Invoke-Stage -Name 'failure' -Script $failedMock
    if ($failed -isnot [bool] -or $failed) { throw 'A failed stage with output must return exactly $false, not a truthy array.' }
    if ($report.stages[-1].status -ne 'failed' -or $report.stages[-1].error -ne 'intentional stage failure') { throw 'Stage failure was not recorded.' }
    $log = Get-Content -LiteralPath (Join-Path $ArtifactsDir 'failure.log') -Raw
    if ($log -notmatch 'failing stage host output' -or $log -notmatch 'failing stage success output') { throw 'Failed stage output was not logged.' }
    if ($script:reports -ne 8) { throw "Expected eight stage reports; got $script:reports" }
    Write-Host 'Windows acceptance helper tests passed.'
} finally {
    if ($null -eq $oldBound) { Remove-Item Env:SANDBOX_ACCEPTANCE_TEST_BOUND -ErrorAction SilentlyContinue }
    else { $env:SANDBOX_ACCEPTANCE_TEST_BOUND = $oldBound }
    if ($null -eq $oldGithubActions) { Remove-Item Env:GITHUB_ACTIONS -ErrorAction SilentlyContinue }
    else { $env:GITHUB_ACTIONS = $oldGithubActions }
    Remove-Item -LiteralPath $ArtifactsDir -Recurse -Force -ErrorAction SilentlyContinue
}

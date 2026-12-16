param(
    [string]$BuildDir = (Join-Path $PSScriptRoot '..\build'),
    [switch]$Setup,
    [switch]$Attacks,
    [switch]$StrictOnly,
    [switch]$RequireClientSmoke,
    [switch]$ConfirmDisposableVM
)
$ErrorActionPreference = 'Stop'
if (-not $ConfirmDisposableVM) { throw 'This script is VM-only. Create a snapshot, then pass -ConfirmDisposableVM.' }

function Invoke-SandboxJson {
    param([string]$Executable, [string[]]$Arguments)
    $oldErrorPreference = $ErrorActionPreference
    $oldNativePreference = $PSNativeCommandUseErrorActionPreference
    $oldExitCode = $LASTEXITCODE
    $ErrorActionPreference = 'Continue'
    # A nonzero payload exit code is expected (for example, 42).
    $PSNativeCommandUseErrorActionPreference = $false
    try {
        $lines = @(& $Executable @Arguments 2>&1)
        $code = $LASTEXITCODE
    } finally {
        $ErrorActionPreference = $oldErrorPreference
        $PSNativeCommandUseErrorActionPreference = $oldNativePreference
        $global:LASTEXITCODE = if ($null -eq $oldExitCode) { 0 } else { $oldExitCode }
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
function Write-SecurityDiagnostic {
    param([string]$Message)
    if ($env:GITHUB_ACTIONS) { Write-Host "::notice::$Message" } else { Write-Host $Message }
}
function Get-SandboxServiceDiagnostic {
    param([string]$Root)
    $details = @()
    try {
        $serviceProcess = Get-Process SandboxService -ErrorAction Stop
        $details += "service pid=$($serviceProcess.Id) handles=$($serviceProcess.HandleCount) threads=$($serviceProcess.Threads.Count)"
    } catch { $details += "service process unavailable: $($_.Exception.Message)" }
    $log = Join-Path $Root 'sandbox.log'
    if (Test-Path -LiteralPath $log) {
        $tail = @(Get-Content -LiteralPath $log -Tail 40 -ErrorAction SilentlyContinue)
        $lastStart = -1
        for ($i = 0; $i -lt $tail.Count; $i++) {
            if ($tail[$i] -match ' START run=') { $lastStart = $i }
        }
        $phases = @()
        for ($i = [Math]::Max(0, $lastStart); $i -lt $tail.Count; $i++) {
            if ($tail[$i] -match 'MEMORY n=(\d+) phase=([a-z-]+) rss=(\d+) private=(\d+) handles=(\d+)') {
                $phases += "$($Matches[2])=$($Matches[3])/$($Matches[4])/$($Matches[5])"
            } elseif ($tail[$i] -match ' (END run=|PIPE ERROR:|SERVICE ERROR:|ERROR run=)(.*)$') {
                $details += ($Matches[1] + $Matches[2])
            }
        }
        if ($phases.Count) { $details += ('service phases (rss/private/handles): ' + ($phases -join ', ')) }
    }
    return ($details -join ' | ')
}
function Invoke-SandboxClientProbe {
    param([string]$Executable, [string]$Directory, [string]$Mode, [pscredential]$Credential)
    $output = Join-Path $Directory ($Mode + '.out')
    $errorFile = Join-Path $Directory ($Mode + '.err')
    $process = Start-Process -FilePath $Executable -ArgumentList $Mode -WorkingDirectory $Directory -Credential $Credential -WindowStyle Hidden -RedirectStandardOutput $output -RedirectStandardError $errorFile -PassThru -Wait
    $details = @()
    if (Test-Path $output) { $details += Get-Content $output -Raw }
    if (Test-Path $errorFile) { $details += Get-Content $errorFile -Raw }
    $text = ($details -join [Environment]::NewLine).Trim()
    if ($process.ExitCode -ne 0) { throw "Standard-user $Mode probe failed (exit $($process.ExitCode)): $text" }
    if ($text) { Write-Host $text }
}
function Test-SandboxStandardUser {
    param([string]$BuildDirectory, [bool]$Required)
    $probe = Join-Path $BuildDirectory 'sandbox_gui_client_test.exe'
    $gui = Join-Path $BuildDirectory 'sandboxgui.exe'
    $dll = Join-Path $BuildDirectory 'sandbox.dll'
    if (-not (Test-Path $probe)) {
        $probe = Join-Path $BuildDirectory 'Release\sandbox_gui_client_test.exe'
        $gui = Join-Path $BuildDirectory 'Release\sandboxgui.exe'
        $dll = Join-Path $BuildDirectory 'Release\sandbox.dll'
    }
    if (-not (Test-Path $probe) -or -not (Test-Path $gui) -or -not (Test-Path $dll)) {
        if ($Required) { throw 'Standard-user GUI smoke requires sandbox_gui_client_test.exe, sandboxgui.exe and sandbox.dll (build with SANDBOX_BUILD_GUI=ON).' }
        Write-Host 'Standard-user GUI smoke skipped: GUI targets were not built.'
        return
    }
    $name = 'sbxg' + [guid]::NewGuid().ToString('N').Substring(0, 10)
    $qualified = "${env:COMPUTERNAME}\$name"
    $password = [guid]::NewGuid().ToString('N') + 'Aa!7'
    $secure = ConvertTo-SecureString $password -AsPlainText -Force
    $credential = [pscredential]::new($qualified, $secure)
    $directory = Join-Path $env:ProgramData ('SandboxGuiSmoke-' + [guid]::NewGuid().ToString('N'))
    $created = $false
    $user = $null
    try {
        $user = New-LocalUser -Name $name -Password $secure -Description 'Disposable SandboxRunner GUI smoke account' -PasswordNeverExpires
        $created = $true
        New-Item -ItemType Directory -Path $directory -Force | Out-Null
        $acl = Get-Acl -LiteralPath $directory
        $rule = [System.Security.AccessControl.FileSystemAccessRule]::new($qualified, [System.Security.AccessControl.FileSystemRights]::Modify,
            [System.Security.AccessControl.InheritanceFlags]'ContainerInherit,ObjectInherit', [System.Security.AccessControl.PropagationFlags]::None,
            [System.Security.AccessControl.AccessControlType]::Allow)
        $acl.AddAccessRule($rule)
        Set-Acl -LiteralPath $directory -AclObject $acl
        foreach ($file in @($probe, $gui, $dll)) { Copy-Item $file $directory -Force }
        $testProbe = Join-Path $directory 'sandbox_gui_client_test.exe'
        Invoke-SandboxClientProbe -Executable $testProbe -Directory $directory -Mode '--denied' -Credential $credential
        Add-LocalGroupMember -Group 'SandboxRunnerClients' -Member $user
        Invoke-SandboxClientProbe -Executable $testProbe -Directory $directory -Mode '--authorized' -Credential $credential
    } finally {
        if ($created) {
            Remove-LocalGroupMember -Group 'SandboxRunnerClients' -Member $user -ErrorAction SilentlyContinue
            Remove-LocalUser -Name $name -ErrorAction SilentlyContinue
        }
        if (Test-Path $directory) { Remove-Item -LiteralPath $directory -Recurse -Force -ErrorAction SilentlyContinue }
    }
}

$root = 'C:\ProgramData\Sandbox'
$payloadRoot = Join-Path $root 'payloads'
$identity = 'sbx_user'
$configPath = Join-Path $root 'config.json'
if (Test-Path $configPath) {
    $config = Get-Content $configPath -Raw | ConvertFrom-Json
    if ($config.identity) { $identity = $config.identity }
}
$cli = Join-Path $BuildDir 'sandboxctl.exe'
$service = Join-Path $BuildDir 'SandboxService.exe'
if (-not (Test-Path $cli)) { $cli = Join-Path $BuildDir 'Release\sandboxctl.exe'; $service = Join-Path $BuildDir 'Release\SandboxService.exe' }
if (-not (Test-Path $cli)) { throw 'Build the project first: cmake --build build --config Release' }
if ($Setup) {
    $existing = Get-Service -Name SandboxRunner -ErrorAction SilentlyContinue
    if ($null -ne $existing -and $existing.Status -ne 'Stopped') {
        $stop = Invoke-SandboxJson -Executable $service -Arguments @('--stop')
        if ($stop.ExitCode -ne 0) { throw "Service --stop failed (exit $($stop.ExitCode)): $($stop.Output)" }
        for ($i = 0; $i -lt 50; $i++) {
            $status = Get-Service -Name SandboxRunner -ErrorAction SilentlyContinue
            if ($null -ne $status -and $status.Status -eq 'Stopped') { break }
            Start-Sleep -Milliseconds 200
        }
    }
    foreach ($command in @('--setup', '--install', '--start')) {
        $serviceArguments = @($command)
        if ($command -eq '--setup') { $serviceArguments += @('--identity', $identity) }
        $serviceResult = Invoke-SandboxJson -Executable $service -Arguments $serviceArguments
        if ($serviceResult.ExitCode -ne 0) { throw "Service $command failed (exit $($serviceResult.ExitCode)): $($serviceResult.Output)" }
    }
}
$ready = $false
$lastPing = $null
for ($i = 0; $i -lt 30; $i++) {
    $lastPing = Invoke-SandboxJson -Executable $cli -Arguments @('--json', 'ping')
    if ($lastPing.ExitCode -eq 0 -and $null -ne $lastPing.Result -and $lastPing.Result.pong -eq $true) { $ready = $true; break }
    Start-Sleep -Milliseconds 500
}
if (-not $ready) {
    $details = @("Last ping (CLI exit $($lastPing.ExitCode)): $($lastPing.Output)")
    $status = Get-Service -Name SandboxRunner -ErrorAction SilentlyContinue
    if ($null -ne $status) { $details += "Service status: $($status.Status)" }
    $log = Join-Path $root 'sandbox.log'
    if (Test-Path $log) { $details += Get-Content $log -Tail 20 }
    throw "Service did not become ready. $($details -join ' | ')"
}
$profiles = Invoke-SandboxJson -Executable $cli -Arguments @('--json', 'profiles')
if ($profiles.ExitCode -ne 0) { throw "profiles failed (CLI exit $($profiles.ExitCode)): $($profiles.Output)" }
$memoryMarker = Join-Path $root 'memory-diagnostics.enabled'
$probeMarker = $false
try {
    if ($env:SANDBOX_MEMORY_DIAGNOSTICS -eq '1' -and -not (Test-Path -LiteralPath $memoryMarker)) {
        New-Item -ItemType File -Force -Path $memoryMarker | Out-Null
        $probeMarker = $true
    }
    $strict = Invoke-SandboxJson -Executable $cli -Arguments @('--json', 'run', '--profile', 'strict', '--exe', 'cmd.exe', '--arg', '/c', '--arg', 'exit', '--arg', '42')
    if ($strict.ExitCode -ne 42 -or $null -eq $strict.Result -or $strict.Result.exit_code -ne 42 -or $strict.Result.termination_reason -ne 'exit') {
        $details = Get-SandboxServiceDiagnostic -Root $root
        if ($details) { $details = "; $details" }
        throw "strict cmd.exe exit 42 failed (CLI exit $($strict.ExitCode)): $($strict.Output)$details"
    }
} finally {
    if ($probeMarker) { Remove-Item -LiteralPath $memoryMarker -Force -ErrorAction SilentlyContinue }
}
if ($StrictOnly) { Write-Host 'Windows strict smoke check completed.'; return }
Test-SandboxStandardUser -BuildDirectory $BuildDir -Required $RequireClientSmoke
$payload = Join-Path $BuildDir 'sandbox_payload.exe'
if (-not (Test-Path $payload)) { $payload = Join-Path $BuildDir 'Release\sandbox_payload.exe' }
if (-not (Test-Path $payload)) { throw 'sandbox_payload.exe not found' }
New-Item -ItemType Directory -Force -Path $payloadRoot | Out-Null
Copy-Item $payload (Join-Path $payloadRoot 'sandbox_payload.exe') -Force
$spawnId = [guid]::NewGuid().ToString()
$spawnArgs = @('--json', 'run', '--profile', 'jit-friendly', '--exe', (Join-Path $payloadRoot 'sandbox_payload.exe'), '--arg', 'spawn', '--run-id', $spawnId)
$spawn = Invoke-SandboxJson -Executable $cli -Arguments $spawnArgs
if ($null -eq $spawn.Result -or $spawn.Result.termination_reason -ne 'spawn_attempt' -or @($spawn.Result.security_events | Where-Object { $_.type -eq 'spawn_attempt' }).Count -eq 0) {
    throw "spawn security JSON failed (CLI exit $($spawn.ExitCode)): $($spawn.Output)"
}
$spawnSources = @($spawn.Result.security_events | ForEach-Object { "$($_.type):$($_.source)" }) -join ', '
Write-SecurityDiagnostic "spawn diagnostic: events=[$spawnSources]"
$log = Join-Path $root 'sandbox.log'
if (Test-Path $log) {
    $logged = Get-Content $log -Tail 100 | Where-Object { $_ -like "*SECURITY run=$spawnId*spawn_attempt*" }
    if (-not $logged) { throw "spawn security event not found in sandbox.log for $spawnId" }
}
$textArgs = @('run', '--profile', 'jit-friendly', '--exe', (Join-Path $payloadRoot 'sandbox_payload.exe'), '--arg', 'spawn')
$text = Invoke-SandboxJson -Executable $cli -Arguments $textArgs
if ($text.Output -notmatch 'security: .*type=spawn_attempt') { throw "spawn security text failed: $($text.Output)" }
$child = Invoke-SandboxJson -Executable $cli -Arguments @('--json', 'run', '--profile', 'strict', '--exe', 'cmd.exe', '--arg', '/c', '--arg', 'cmd.exe /c exit 0')
if ($null -ne $child.Result) {
    $sources = @($child.Result.security_events | ForEach-Object { "$($_.type):$($_.source):$($_.action):$($_.target)" }) -join ', '
    $auditWarnings = @($child.Result.warnings | Where-Object { $_ -like 'ETW *' }) -join '; '
    Write-SecurityDiagnostic "strict child diagnostic: reason=$($child.Result.termination_reason) exit=$($child.Result.exit_code) events=[$sources] warnings=[$auditWarnings]"
}
$access = Invoke-SandboxJson -Executable $cli -Arguments @('--json', 'run', '--profile', 'jit-friendly', '--exe', (Join-Path $payloadRoot 'sandbox_payload.exe'), '--arg', 'access')
if ($null -ne $access.Result) {
    $sources = @($access.Result.security_events | ForEach-Object { "$($_.type):$($_.source)" }) -join ', '
    $auditWarnings = @($access.Result.warnings | Where-Object { $_ -like 'ETW *' }) -join '; '
    Write-SecurityDiagnostic "access diagnostic: reason=$($access.Result.termination_reason) exit=$($access.Result.exit_code) events=[$sources] warnings=[$auditWarnings]"
}
$registry = Invoke-SandboxJson -Executable $cli -Arguments @('--json', 'run', '--profile', 'jit-friendly', '--exe', (Join-Path $payloadRoot 'sandbox_payload.exe'), '--arg', 'registry')
if ($null -ne $registry.Result) {
    $sources = @($registry.Result.security_events | ForEach-Object { "$($_.type):$($_.source)" }) -join ', '
    $auditWarnings = @($registry.Result.warnings | Where-Object { $_ -like 'ETW *' }) -join '; '
    Write-SecurityDiagnostic "registry diagnostic: reason=$($registry.Result.termination_reason) exit=$($registry.Result.exit_code) events=[$sources] warnings=[$auditWarnings]"
}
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
        if ($case -eq 'A12' -and $result.Result.stdout.data -notmatch '(?m)^case=A12 code=5\r?$') {
            throw "A12 did not report ACCESS_DENIED for the protected SAM subkey: $($result.Output)"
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

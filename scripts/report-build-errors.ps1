param([string]$Path = "build.log")

if (-not (Test-Path $Path)) { return }

$matches = Select-String -Path $Path -Pattern 'fatal error|error [A-Z]+[0-9]+|error:|CMake Error|FAILED|warning [A-Z]+[0-9]+' -CaseSensitive:$false | Select-Object -First 20
foreach ($match in $matches) {
    $message = $match.Line -replace '%', '%25' -replace '\r', '%0D' -replace '\n', '%0A'
    Write-Output "::error::$message"
}

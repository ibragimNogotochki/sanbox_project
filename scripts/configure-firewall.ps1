# Legacy optional outbound rule. Windows SandboxRunner now installs per-run WFP rules automatically; this is not required.
param(
    [string]$Identity = 'sbx_user',
    [switch]$Remove
)
$ErrorActionPreference = 'Stop'
$name = 'SandboxRunner - block outbound for ' + $Identity
if ($Remove) {
    Get-NetFirewallRule -DisplayName $name -ErrorAction SilentlyContinue | Remove-NetFirewallRule
    Write-Host 'Firewall rule removed.'
    exit 0
}
$user = Get-LocalUser -Name $Identity -ErrorAction SilentlyContinue
if (-not $user) { throw "Identity $Identity does not exist; run SandboxService.exe --setup first." }
$existing = Get-NetFirewallRule -DisplayName $name -ErrorAction SilentlyContinue
if (-not $existing) {
    New-NetFirewallRule -DisplayName $name -Direction Outbound -Action Block -LocalUser ("D:(A;;CC;;;" + $user.SID.Value + ")") -Profile Any | Out-Null
}
Write-Host 'Outbound block rule configured. Verify in an isolated VM; this script is not invoked automatically by the service.'

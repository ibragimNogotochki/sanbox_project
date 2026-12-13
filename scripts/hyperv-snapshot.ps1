param(
    [Parameter(Mandatory=$true)][string]$VMName,
    [string]$CheckpointName = 'SandboxRunner baseline',
    [switch]$Restore
)
$ErrorActionPreference = 'Stop'
if (-not (Get-Module -ListAvailable Hyper-V)) { throw 'Hyper-V PowerShell module is required (run on the host, as administrator).' }
if ($Restore) {
    $checkpoint = Get-VMSnapshot -VMName $VMName -Name $CheckpointName -ErrorAction Stop
    Restore-VMSnapshot -VMSnapshot $checkpoint -Confirm:$false
    Write-Host "Restored $VMName to $CheckpointName."
} else {
    Checkpoint-VM -Name $VMName -SnapshotName $CheckpointName
    Write-Host "Created checkpoint $CheckpointName for $VMName."
}

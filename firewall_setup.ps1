<#
SecureVault lab firewall setup (Windows, run manually as Administrator).

WHY: the lab server should be reachable only from the trusted lab subnet,
not from every network Windows can see.  This script is deliberately NOT run
by the application.  Review the subnet first, then run it yourself in an
elevated PowerShell window on a machine you are authorised to configure.
Undo with .\firewall_undo.ps1
#>
param(
    [string]$LabSubnet = "192.168.1.0/24",
    [int]$Port = 5000
)
$ErrorActionPreference = "Stop"
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = New-Object Security.Principal.WindowsPrincipal($identity)
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw "Run PowerShell as Administrator first. No rule was changed."
}
if (Get-NetFirewallRule -DisplayName "SecureVault Lab HTTPS" -ErrorAction SilentlyContinue) {
    Write-Host "Rule 'SecureVault Lab HTTPS' already exists; leaving it unchanged."
    exit 0
}
New-NetFirewallRule -DisplayName "SecureVault Lab HTTPS" `
    -Direction Inbound -Action Allow -Protocol TCP -LocalPort $Port `
    -RemoteAddress $LabSubnet -Profile Private | Out-Null
Write-Host "Allowed TCP $Port from $LabSubnet on Private networks only."
Write-Host "Undo: .\firewall_undo.ps1"

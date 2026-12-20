<#
Remove the SecureVault lab firewall rule created by firewall_setup.ps1.
Run manually in elevated PowerShell.  No other firewall rule is touched.
#>
$ErrorActionPreference = "Stop"
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = New-Object Security.Principal.WindowsPrincipal($identity)
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw "Run PowerShell as Administrator first. No rule was changed."
}
$rule = Get-NetFirewallRule -DisplayName "SecureVault Lab HTTPS" -ErrorAction SilentlyContinue
if ($rule) {
    $rule | Remove-NetFirewallRule
    Write-Host "Removed 'SecureVault Lab HTTPS'."
} else {
    Write-Host "No 'SecureVault Lab HTTPS' rule found; nothing to remove."
}

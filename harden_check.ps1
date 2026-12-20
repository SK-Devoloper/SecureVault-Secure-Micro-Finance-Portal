<#
SecureVault Windows hardening CHECK (read-only).

WHY read-only: an assessment script should report posture without silently
changing a student's machine.  It prints findings for the report/demo and
changes nothing.  Run in PowerShell from the project folder.
#>
$ErrorActionPreference = "Continue"
Write-Host "== SecureVault hardening check (read-only) =="
try {
    $profiles = Get-NetFirewallProfile | Select-Object Name, Enabled
    $profiles | Format-Table -AutoSize
} catch { Write-Host "Firewall profile check unavailable: $_" }
try {
    $mp = Get-MpComputerStatus
    Write-Host "Antivirus enabled: $($mp.AntivirusEnabled)"
    Write-Host "Real-time protection: $($mp.RealTimeProtectionEnabled)"
} catch { Write-Host "Defender status unavailable: $_" }
Write-Host "`nListening TCP ports (review anything unexpected):"
try {
    Get-NetTCPConnection -State Listen |
        Select-Object LocalAddress, LocalPort, OwningProcess |
        Sort-Object LocalPort | Format-Table -AutoSize
} catch { Write-Host "Listening-port check unavailable: $_" }
foreach ($name in @(".env", "securevault.db", "securevault.key",
                    "instance\keys\loan_signing_key.pem",
                    "instance\certs\securevault-key.pem")) {
    if (Test-Path $name) {
        Write-Host "Private file present (restrict its ACL, never commit): $name"
    } else {
        Write-Host "Not present yet: $name"
    }
}
if ($env:SECUREVAULT_DEBUG -eq "true") {
    Write-Host "WARNING: SECUREVAULT_DEBUG=true in this terminal."
} else {
    Write-Host "SECUREVAULT_DEBUG is not true in this terminal."
}
Write-Host "Check complete. Nothing was changed."

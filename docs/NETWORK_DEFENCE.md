# Network and Endpoint Defence

## Intended lab topology

- One Windows machine acts as the SecureVault server.
- Staff/customer test machines connect only from the trusted office/lab LAN.
- The application is not exposed directly to the public internet.
- HTTPS is used for demonstration; HTTP is only for initial local testing.

## Firewall policy

Default position: block unsolicited inbound traffic, allow only the
SecureVault port from the lab subnet, and allow required outbound update/DNS
traffic through the organisation's normal controls. Replace
`192.168.1.0/24` with the actual lab subnet and run PowerShell as
administrator only on a machine you are authorised to configure:

```powershell
New-NetFirewallRule -DisplayName "SecureVault Lab HTTPS" `
  -Direction Inbound -Action Allow -Protocol TCP -LocalPort 5000 `
  -RemoteAddress 192.168.1.0/24 -Profile Private
```

Review listening services before the demo:

```powershell
Get-NetTCPConnection -State Listen |
  Select-Object LocalAddress, LocalPort, OwningProcess |
  Sort-Object LocalPort
```

Remove or disable services that are not required for the lab. Do not create
a public port-forward to the Flask development server.

The same policy is provided as manual, reversible scripts. Review the lab
subnet first; they are never run by the application:

```powershell
.\harden_check.ps1
.\firewall_setup.ps1 -LabSubnet 192.168.1.0/24
.\firewall_undo.ps1
python arp_monitor.py --set-baseline
python arp_monitor.py
```

`harden_check.ps1` is read-only. The firewall scripts require elevated
PowerShell, touch only the named `SecureVault Lab HTTPS` rule, and the undo
script removes that rule.

## Endpoint hardening checklist

- Windows and browser updates installed; anti-malware enabled.
- Standard user account for daily work; separate admin account where possible.
- Disk encryption enabled on the server laptop/PC.
- `SECUREVAULT_DEBUG=false`; strong unique Flask secret in `.env`.
- Restrict NTFS permissions on `.env`, `securevault.db`, `securevault.key`,
  `instance/certs/`, and `instance/keys/` to the service/owner account.
- Back up database and key separately; test restoration.
- Lock the screen when unattended; do not demo with real customer data.
- Keep Python packages updated and review `requirements.txt` changes.

## Detection demonstration

On your own lab network, record the trusted ARP baseline, then monitor:

```powershell
python network_monitor.py --set-arp-baseline
python network_monitor.py
```

The monitor reports total connections, connection states, listening ports,
established remote-IP count, threshold alerts, and whether a known IP now
has a different MAC address. A mismatch can indicate ARP spoofing, but it
can also follow a router replacement, virtualisation change, or DHCP/network
reconfiguration. Investigate before concluding an attack occurred.

Do not perform ARP spoofing or packet interception against any network you
do not own or have explicit permission to test. For the assessed demo, the
automated ARP-detector test and a baseline/mismatch explanation are safer
than attacking a shared university network.

## Limitations

Monitoring is snapshot-based, not continuous packet inspection. It can miss
short attacks and cannot prove that traffic was intercepted. A production
deployment would add central logging, an IDS/IPS or managed endpoint
detection, network segmentation, and a production reverse proxy/WSGI server.

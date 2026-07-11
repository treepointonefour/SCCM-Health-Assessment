# SCCM Health Assessment

A production-grade, modular PowerShell 5.1 health assessment script for Microsoft Endpoint
Configuration Manager (SCCM / ConfigMgr) endpoints.

---

## Overview

`Invoke-SCCMHealthAssessment.ps1` performs a comprehensive local discovery audit on Windows
endpoints to determine whether the SCCM client is healthy, functional, and actively
communicating. It is designed to be deployed at scale via a management console (e.g. Trellix
Agent) and runs under `NT AUTHORITY\SYSTEM`.

### Outputs

| Artefact | Path |
|---|---|
| JSON snapshot | `%SystemDrive%\ProgramData\SCCMHealth\Data\HealthSnapshot.json` |
| Audit log | `%SystemDrive%\ProgramData\SCCMHealth\Logs\EndpointAudit.log` |

---

## Requirements

| Item | Requirement |
|---|---|
| PowerShell | 5.1 (Desktop edition) |
| OS | Windows 10, 11, Server 2016–2025 |
| Architecture | 64-bit host process |
| Execution account | `NT AUTHORITY\SYSTEM` (or local Administrator) |

> **Note** The script is invoked by a 64-bit CMD wrapper to escape WoW64 redirectors.
> Registry paths are queried against the native 64-bit hive (no `Wow6432Node` redirection).

---

## Deployment

### Manual / Interactive

```powershell
# Run from an elevated 64-bit PowerShell 5.1 session
Set-ExecutionPolicy Bypass -Scope Process -Force
& "C:\path\to\Invoke-SCCMHealthAssessment.ps1"
```

### Via CMD Wrapper (64-bit, SYSTEM context)

```cmd
%SystemRoot%\SysNative\WindowsPowerShell\v1.0\powershell.exe -NoProfile -ExecutionPolicy Bypass -File "Invoke-SCCMHealthAssessment.ps1"
```

### Via Trellix / ePO / Scheduled Task

Deploy the script to a staging path and invoke it through the agent console as a task running
under `NT AUTHORITY\SYSTEM`, using the CMD wrapper above.

---

## Architecture

The script follows a strict modular pattern: each diagnostic category is encapsulated in its
own function that returns an isolated `[PSCustomObject]`. The main body (`Invoke-SCCMHealthAssessment`)
aggregates all module outputs into a single ordered hashtable before serialising it to JSON.

```
Invoke-SCCMHealthAssessment.ps1
│
├── Initialize-AppDirectories     # Directory provisioning + ACL enforcement
├── Write-AuditLog                # Timestamped logging + size-based log rotation
│
├── Get-OSBaseline                # Module A – OS, clock drift, disk, last patch
├── Get-WMIHealth                 # Module B – WMI 100-point scoring matrix
├── Get-SCCMClientHealth          # Module C – SCCM client internals
├── Get-NetworkContext            # Module D – Network, VPN, boundary, latency
│   ├── Convert-ToCIDR            #   Helper – IP + mask → CIDR notation
│   └── Invoke-PingWithTimeout    #   Helper – ICMP ping with 2-second timeout
└── Get-WindowsUpdateHealth       # Module E – WUA/BITS services + pending reboot
```

### Adding / Removing a Module

1. Write a new `function Get-XxxHealth { ... }` that returns a `[PSCustomObject]`.
2. Call it inside `Invoke-SCCMHealthAssessment` under *Phase 1*.
3. Add the result as a new key in the `$master` ordered hashtable in *Phase 2*.

---

## Diagnostic Modules

### A – Core OS Baseline & Storage

| Field | Description |
|---|---|
| `OS_Caption` | Operating system caption string |
| `OS_Version` | Full version string (`Major.Minor.Build.Revision`) |
| `LastBootUpTime` | UTC timestamp of last system boot |
| `TimeDiffFromDC_Seconds` | Clock drift relative to network time (seconds) |
| `SystemDriveFreePercent` | System drive free space percentage |
| `LastPatchDate` | UTC timestamp of the most recently installed update |

### B – WMI Health Scoring (100-point matrix)

| Component | Points | Criteria |
|---|---|---|
| Repository Integrity | 20 | `winmgmt /verifyrepository` returns "consistent" |
| Core Query Responsiveness | 30 | Win32_OperatingSystem / ComputerSystem / Processor (10 ea, 5-sec timeout) |
| Namespace Availability | 20 | root\cimv2, root\default, root\wmi, root\ccm (5 ea) |
| Provider Validation | 10 | `__Win32Provider` instances exist |
| Service Engine State | 10 | `winmgmt` service is Running |
| Operational Error Tracking | 10 | WMI-Activity/Operational errors in past 24 h (10=0, 5=<5, 0=≥5) |

Rating thresholds: **Excellent** ≥90 · **Good** ≥75 · **Fair** ≥50 · **Poor** <50

### C – SCCM Client Internals

| Field | Description |
|---|---|
| `Client_Installed` | Registry key + namespace binding both present |
| `Client_Version` | Build version from `root\ccm:SMS_Client` |
| `CcmExec_Status` | `CcmExec` (SMS Agent Host) service state |
| `Assigned_SiteCode` | Assigned site code |
| `Current_MP` | Current Management Point FQDN |
| `MP_HTTP_Status` | HTTP response code from the MP (2-second timeout) |
| `Cache_Size_MB` | Total allocated cache size |
| `Cache_Free_MB` | Remaining available cache |
| `Corrupt_GUID_Detected` | Whether the SMS GUID is blank or malformed |

### D – Network & Boundary Context

| Field | Description |
|---|---|
| `Is_VPN` | Active adapter matches VPN keywords or corporate subnets |
| `Active_IP` | Primary active IPv4 address |
| `Active_Subnet` | CIDR notation (e.g. `10.142.45.0/24`) |
| `Boundary_Group_Detected` | Boundary group from CCM LocationServices registry |
| `Ping_To_MP_MS` | Round-trip latency to MP (ms; 2-second timeout) |
| `Ping_To_DP_MS` | Round-trip latency to DP (ms; 2-second timeout) |

### E – Windows Update Engine

| Field | Description |
|---|---|
| `WUAuserv_Status` | Windows Update service state |
| `Bits_Status` | BITS service state |
| `LastSuccessScanTime` | UTC timestamp of last successful WU scan |
| `LastScanErrorCode` | Hex error code from last scan failure |
| `PendingReboot` | Checks CBS, WindowsUpdate, and PendingFileRenameOperations registry keys |

---

## Example JSON Output

```json
{
  "Timestamp": "2026-07-11T14:57:00Z",
  "ComputerName": "DESKTOP-ENV01",
  "Execution_Context": {
    "RunAsUser": "NT AUTHORITY\\SYSTEM",
    "IsAdministrator": true
  },
  "OS_Baseline": {
    "OS_Caption": "Microsoft Windows 11 Enterprise",
    "OS_Version": "10.0.22631.3807",
    "LastBootUpTime": "2026-07-05T08:12:00Z",
    "TimeDiffFromDC_Seconds": 2,
    "SystemDriveFreePercent": 24.3,
    "LastPatchDate": "2026-06-09T18:30:00Z"
  },
  "WMI_Status": {
    "Repository_Verified": true,
    "CCM_Namespace_Accessible": true,
    "WMI_Health_Score": 90,
    "WMI_Rating": "Excellent"
  },
  "SCCM_Client_Health": {
    "Client_Installed": true,
    "Client_Version": "5.00.9128.1000",
    "CcmExec_Status": "Running",
    "Assigned_SiteCode": "OTT",
    "Current_MP": "sccm-mp01.internal.domain",
    "MP_HTTP_Status": 200,
    "Cache_Size_MB": 20480,
    "Cache_Free_MB": 14200,
    "Corrupt_GUID_Detected": false
  },
  "Update_Engine": {
    "WUAuserv_Status": "Running",
    "Bits_Status": "Running",
    "LastSuccessScanTime": "2026-07-10T22:05:12Z",
    "LastScanErrorCode": "0x00000000",
    "PendingReboot": false
  },
  "Network_Context": {
    "Is_VPN": true,
    "Active_IP": "10.142.45.89",
    "Active_Subnet": "10.142.45.0/24",
    "Boundary_Group_Detected": "CA-OTT-VPN-01",
    "Ping_To_MP_MS": 35,
    "Ping_To_DP_MS": 42
  }
}
```

---

## File Management

* **Root path**: `%SystemDrive%\ProgramData\SCCMHealth`
* **Subdirectories**: `.\Logs`, `.\Data` — auto-created on first run.
* **ACLs**: `BUILTIN\Administrators` and `NT AUTHORITY\SYSTEM` → Full Control;
  `BUILTIN\Users` → Read & Execute.
* **Log rotation**: When `EndpointAudit.log` exceeds **5 MB**, it is copied to
  `EndpointAudit.log.old` (overwriting any previous backup) and the active log is
  cleared with `Clear-Content` (no `Remove-Item`/`Rename-Item` to avoid file-lock
  crashes).
* **JSON**: Completely overwritten on every successful run.

---

## Security Notes

* `Get-WmiObject` is **strictly banned**; only `Get-CimInstance` is used.
* All network handshakes enforce a **2-second timeout** (ICMP and HTTP).
* Registry access targets the native **64-bit hive** (`HKLM:\Software\Microsoft\CCM`),
  bypassing `Wow6432Node` redirection.
* Every module is wrapped in `try/catch` with `-ErrorAction Stop` so a single failing
  check cannot crash the script thread.

---

## License

MIT

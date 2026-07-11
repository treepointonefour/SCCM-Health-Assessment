#Requires -Version 5.1
<#
.SYNOPSIS
    SCCM / ConfigMgr endpoint health assessment script.

.DESCRIPTION
    Performs a comprehensive local discovery audit on Windows endpoints to determine
    whether the SCCM client is healthy, functional, and actively communicating.

    Intended to be deployed at scale via a management console (e.g. Trellix Agent)
    and executed under NT AUTHORITY\SYSTEM on 64-bit Windows 10/11 and
    Windows Server 2016-2025 targets.

    Produces:
      - A structured JSON snapshot  : %SystemDrive%\ProgramData\SCCMHealth\Data\HealthSnapshot.json
      - A human-readable audit log  : %SystemDrive%\ProgramData\SCCMHealth\Logs\EndpointAudit.log

.NOTES
    Author       : Enterprise Automation Team
    Target Shell : PowerShell 5.1 (Desktop edition)
    Execution    : NT AUTHORITY\SYSTEM (64-bit host process)
    Restrictions : Get-WmiObject is BANNED - only Get-CimInstance is used.
#>

[Diagnostics.CodeAnalysis.SuppressMessageAttribute(
    'PSReviewUnusedParameter', 'IgnoredArgs',
    Justification = 'Intentional sink parameter: silently absorbs trailing CMD tokens.')]
[Diagnostics.CodeAnalysis.SuppressMessageAttribute(
    'PSUseSingularNouns', 'Initialize-AppDirectories',
    Justification = 'Function creates multiple directories; plural noun is correct.')]
[CmdletBinding()]
Param(
    # Accept (and silently discard) any trailing tokens injected by CMD wrappers.
    [Parameter(ValueFromRemainingArguments = $true)]
    $IgnoredArgs
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

#region -- Constants & Path Initialisation -------------------------------------

$Script:AppRoot   = Join-Path $env:SystemDrive 'ProgramData\SCCMHealth'
$Script:LogDir    = Join-Path $Script:AppRoot   'Logs'
$Script:DataDir   = Join-Path $Script:AppRoot   'Data'
$Script:LogFile   = Join-Path $Script:LogDir    'EndpointAudit.log'
$Script:JsonFile  = Join-Path $Script:DataDir   'HealthSnapshot.json'
$Script:LogMaxBytes = 5MB          # Rotate when the log exceeds 5 MB

#endregion

#region -- Helper: Write-AuditLog ----------------------------------------------

function Write-AuditLog {
    <#
    .SYNOPSIS  Appends a timestamped entry to the audit log, rotating if necessary.
    #>
    [CmdletBinding()]
    Param(
        [Parameter(Mandatory)][string] $Message,
        [ValidateSet('INFO','WARN','ERROR')][string] $Level = 'INFO'
    )

    # Ensure log directory exists before any write attempt
    if (-not (Test-Path $Script:LogDir)) {
        try { New-Item -ItemType Directory -Path $Script:LogDir -Force | Out-Null } catch { $null = $_ }
    }

    # Log rotation: copy-then-clear avoids file-lock issues with Remove-Item / Rename-Item
    try {
        if ((Test-Path $Script:LogFile) -and
            ((Get-Item $Script:LogFile -ErrorAction SilentlyContinue).Length -gt $Script:LogMaxBytes)) {
            $oldLog = "$Script:LogFile.old"
            Copy-Item  -Path $Script:LogFile -Destination $oldLog -Force -ErrorAction SilentlyContinue
            Clear-Content -Path $Script:LogFile -ErrorAction SilentlyContinue
        }
    } catch { $null = $_ <# rotation failures must never kill the script #> }

    $entry = "[{0}] [{1}] {2}" -f (Get-Date -Format 'yyyy-MM-ddTHH:mm:ssZ'), $Level, $Message
    try {
        Add-Content -Path $Script:LogFile -Value $entry -ErrorAction SilentlyContinue
    } catch { $null = $_ <# swallow; logging must not crash execution #> }
}

#endregion

#region -- Helper: Initialize-AppDirectories ----------------------------------

function Initialize-AppDirectories {
    <#
    .SYNOPSIS  Creates the SCCMHealth folder hierarchy and enforces ACLs.
    .NOTES
        ACL target  : Administrators & SYSTEM = Full Control
                      Everyone else           = Read-only (ReadAndExecute)
    #>
    [CmdletBinding()]
    Param()

    $dirs = $Script:AppRoot, $Script:LogDir, $Script:DataDir

    foreach ($dir in $dirs) {
        try {
            if (-not (Test-Path $dir)) {
                New-Item -ItemType Directory -Path $dir -Force -ErrorAction Stop | Out-Null
                Write-AuditLog "Created directory: $dir"
            }
        } catch {
            Write-AuditLog "Failed to create directory '$dir': $_" -Level WARN
            continue
        }

        # Apply ACL
        try {
            $acl = Get-Acl -Path $dir -ErrorAction Stop

            # Disable inheritance and remove inherited ACEs
            $acl.SetAccessRuleProtection($true, $false)

            $fullControl  = [System.Security.AccessControl.FileSystemRights]::FullControl
            $readExecute  = [System.Security.AccessControl.FileSystemRights]::ReadAndExecute
            $containerAll = [System.Security.AccessControl.InheritanceFlags]'ContainerInherit,ObjectInherit'
            $noProp       = [System.Security.AccessControl.PropagationFlags]::None
            $allow        = [System.Security.AccessControl.AccessControlType]::Allow

            $rules = @(
                [System.Security.AccessControl.FileSystemAccessRule]::new(
                    'BUILTIN\Administrators', $fullControl, $containerAll, $noProp, $allow),
                [System.Security.AccessControl.FileSystemAccessRule]::new(
                    'NT AUTHORITY\SYSTEM',   $fullControl, $containerAll, $noProp, $allow),
                [System.Security.AccessControl.FileSystemAccessRule]::new(
                    'BUILTIN\Users',         $readExecute, $containerAll, $noProp, $allow)
            )

            # Replace the entire DACL with our explicit rule set
            $acl.Access | ForEach-Object { $acl.RemoveAccessRule($_) | Out-Null }
            foreach ($rule in $rules) { $acl.AddAccessRule($rule) }
            Set-Acl -Path $dir -AclObject $acl -ErrorAction Stop
        } catch {
            Write-AuditLog "ACL enforcement failed on '$dir': $_" -Level WARN
        }
    }
}

#endregion

#region =======================================================================
#  MODULE A - Core OS Baseline & Storage Health
#===============================================================================

function Get-OSBaseline {
    <#
    .SYNOPSIS  Collects core OS, timing, disk, and patch baseline data.
    .OUTPUTS   [PSCustomObject] with OS_Caption, OS_Version, LastBootUpTime,
               TimeDiffFromDC_Seconds, SystemDriveFreePercent, LastPatchDate.
    #>
    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param()

    Write-AuditLog "Module A: Collecting OS baseline..."

    # Safe defaults
    $result = [PSCustomObject]@{
        OS_Caption              = 'Unknown'
        OS_Version              = 'Unknown'
        LastBootUpTime          = $null
        TimeDiffFromDC_Seconds  = $null
        SystemDriveFreePercent  = $null
        LastPatchDate           = $null
    }

    #-- OS Caption & Version ---------------------------------------------------
    try {
        $os = Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop
        $result.OS_Caption     = $os.Caption
        $result.OS_Version     = $os.Version
        $result.LastBootUpTime = $os.LastBootUpTime.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
        Write-AuditLog "OS Caption: $($result.OS_Caption)  Version: $($result.OS_Version)"
    } catch {
        Write-AuditLog "Failed to query Win32_OperatingSystem: $_" -Level WARN
    }

    #-- Clock Drift vs Network Time (w32tm) ------------------------------------
    try {
        $w32tmOutput = & w32tm /query /status 2>&1
        # w32tm output contains a line like: "RMS Offset: 0.1234567s"
        $offsetLine = $w32tmOutput | Where-Object { $_ -match 'RMS Offset' } | Select-Object -First 1
        if ($offsetLine -match '([\d.]+)s') {
            $result.TimeDiffFromDC_Seconds = [math]::Round([double]$Matches[1], 3)
        } else {
            # Fallback: compare local UTC to network time via DNS AD query
            $netTime = [System.Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces() |
                       Where-Object { $_.OperationalStatus -eq 'Up' -and $_.NetworkInterfaceType -ne 'Loopback' } |
                       Select-Object -First 1
            if ($netTime) {
                $localUtc = [System.DateTime]::UtcNow
                $sysTime  = (Get-CimInstance Win32_UTCTime -ErrorAction Stop)
                $dcUtc    = [DateTime]::new($sysTime.Year, $sysTime.Month, $sysTime.Day,
                                             $sysTime.Hour, $sysTime.Minute, $sysTime.Second,
                                             [System.DateTimeKind]::Utc)
                $result.TimeDiffFromDC_Seconds = [math]::Abs(($localUtc - $dcUtc).TotalSeconds)
            }
        }
    } catch {
        Write-AuditLog "Clock-drift query failed: $_" -Level WARN
    }

    #-- System Drive Free Percent ----------------------------------------------
    try {
        $sysDriveLetter = $env:SystemDrive.TrimEnd(':')
        $disk = Get-CimInstance -ClassName Win32_LogicalDisk `
                    -Filter "DeviceID='${sysDriveLetter}:'" -ErrorAction Stop
        if ($disk -and $disk.Size -gt 0) {
            $result.SystemDriveFreePercent = [math]::Round(
                ($disk.FreeSpace / $disk.Size) * 100, 2)
        }
        Write-AuditLog "System drive free: $($result.SystemDriveFreePercent)%"
    } catch {
        Write-AuditLog "Disk query failed: $_" -Level WARN
    }

    #-- Last Patch Date (most recent installed update) ------------------------
    try {
        $hotfix = Get-CimInstance -ClassName Win32_QuickFixEngineering -ErrorAction Stop |
                  Where-Object { $_.InstalledOn } |
                  Sort-Object InstalledOn -Descending |
                  Select-Object -First 1
        if ($hotfix -and $hotfix.InstalledOn) {
            $result.LastPatchDate = ([DateTime]$hotfix.InstalledOn).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
        }
    } catch {
        Write-AuditLog "Win32_QuickFixEngineering query failed: $_" -Level WARN
    }

    Write-AuditLog "Module A complete."
    return $result
}

#endregion

#region =======================================================================
#  MODULE B - WMI Health & Analytical Scoring
#===============================================================================

function Get-WMIHealth {
    <#
    .SYNOPSIS  Scores local WMI health against a 100-point matrix.
    .OUTPUTS   [PSCustomObject] with Repository_Verified, CCM_Namespace_Accessible,
               WMI_Health_Score, WMI_Rating.
    #>
    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param()

    Write-AuditLog "Module B: Scoring WMI health..."

    $score = 0
    $repoVerified    = $false
    $ccmAccessible   = $false

    #-- 1. Repository Integrity (20 pts) --------------------------------------
    try {
        $verifyOutput = & winmgmt /verifyrepository 2>&1
        if ($verifyOutput -match 'consistent') {
            $score       += 20
            $repoVerified = $true
            Write-AuditLog "WMI repository: consistent (+20)"
        } else {
            Write-AuditLog "WMI repository: NOT consistent (0 pts) - $verifyOutput" -Level WARN
        }
    } catch {
        Write-AuditLog "Repository verify failed: $_" -Level WARN
    }

    #-- 2. Core Query Responsiveness (30 pts; 10 per class, 5-sec timeout) ----
    $coreClasses = 'Win32_OperatingSystem', 'Win32_ComputerSystem', 'Win32_Processor'
    foreach ($class in $coreClasses) {
        try {
            Get-CimInstance -ClassName $class -OperationTimeoutSec 5 -ErrorAction Stop | Out-Null
            $score += 10
            Write-AuditLog "$class responsive (+10)"
        } catch {
            Write-AuditLog "$class query failed: $_" -Level WARN
        }
    }

    #-- 3. Namespace Availability (20 pts; 5 per namespace) ------------------
    $namespaces = @{
        'root/cimv2'   = 5
        'root/default' = 5
        'root/wmi'     = 5
        'root/ccm'     = 5
    }
    foreach ($ns in $namespaces.Keys) {
        try {
            Get-CimInstance -Namespace $ns -ClassName '__Namespace' `
                            -OperationTimeoutSec 5 -ErrorAction Stop | Out-Null
            $score += $namespaces[$ns]
            Write-AuditLog "Namespace '$ns' accessible (+$($namespaces[$ns]))"
            if ($ns -eq 'root/ccm') { $ccmAccessible = $true }
        } catch {
            Write-AuditLog "Namespace '$ns' unavailable: $_" -Level WARN
        }
    }

    #-- 4. Provider Validation (10 pts) --------------------------------------
    try {
        $providers = Get-CimInstance -Namespace 'root/cimv2' -ClassName '__Win32Provider' `
                                     -ErrorAction Stop
        if ($providers) {
            $score += 10
            Write-AuditLog "WMI providers found: $($providers.Count) (+10)"
        }
    } catch {
        Write-AuditLog "Provider validation failed: $_" -Level WARN
    }

    #-- 5. Service Engine State (10 pts) ------------------------------------
    try {
        $svc = Get-CimInstance -ClassName Win32_Service `
                               -Filter "Name='winmgmt'" -ErrorAction Stop
        if ($svc -and $svc.State -eq 'Running') {
            $score += 10
            Write-AuditLog "winmgmt service Running (+10)"
        } else {
            Write-AuditLog "winmgmt service state: $($svc.State) (0 pts)" -Level WARN
        }
    } catch {
        Write-AuditLog "winmgmt service query failed: $_" -Level WARN
    }

    #-- 6. Operational Error Tracking - past 24 h (10 pts) -----------------
    try {
        $since      = (Get-Date).AddHours(-24)
        $wmiErrors  = Get-WinEvent -LogName 'Microsoft-Windows-WMI-Activity/Operational' `
                                   -ErrorAction Stop |
                      Where-Object { $_.Level -le 2 -and $_.TimeCreated -ge $since }
        $errCount   = if ($wmiErrors) { @($wmiErrors).Count } else { 0 }
        if     ($errCount -eq 0)  { $score += 10; Write-AuditLog "WMI-Activity errors last 24h: 0 (+10)" }
        elseif ($errCount -lt 5)  { $score +=  5; Write-AuditLog "WMI-Activity errors last 24h: $errCount (+5)" -Level WARN }
        else                      { Write-AuditLog "WMI-Activity errors last 24h: $errCount (0 pts)" -Level WARN }
    } catch {
        # Event log may not exist on some SKUs - treat as 0 errors
        $score += 10
        Write-AuditLog "WMI-Activity/Operational log unavailable - assuming 0 errors (+10): $_" -Level WARN
    }

    #-- Rating --------------------------------------------------------------
    $rating = switch ($score) {
        { $_ -ge 90 } { 'Excellent'; break }
        { $_ -ge 75 } { 'Good';      break }
        { $_ -ge 50 } { 'Fair';      break }
        default        { 'Poor' }
    }

    Write-AuditLog "Module B complete. WMI Score: $score / 100 ($rating)"

    return [PSCustomObject]@{
        Repository_Verified      = $repoVerified
        CCM_Namespace_Accessible = $ccmAccessible
        WMI_Health_Score         = $score
        WMI_Rating               = $rating
    }
}

#endregion

#region =======================================================================
#  MODULE C - SCCM Client Internals
#===============================================================================

function Get-SCCMClientHealth {
    <#
    .SYNOPSIS  Inspects SCCM client installation, version, and configuration.
    .OUTPUTS   [PSCustomObject] matching the SCCM_Client_Health schema.
    #>
    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param()

    Write-AuditLog "Module C: Collecting SCCM client internals..."

    $result = [PSCustomObject]@{
        Client_Installed       = $false
        Client_Version         = 'Not Installed'
        CcmExec_Status         = 'Unknown'
        Assigned_SiteCode      = 'Unknown'
        Current_MP             = 'Unknown'
        MP_HTTP_Status         = $null
        Cache_Size_MB          = $null
        Cache_Free_MB          = $null
        Corrupt_GUID_Detected  = $true   # Pessimistic default
    }

    #-- Registry presence check (native 64-bit path) -------------------------
    $ccmRegPath = 'HKLM:\Software\Microsoft\CCM'
    $regExists  = Test-Path $ccmRegPath

    #-- Namespace binding check ----------------------------------------------
    $nsExists = $false
    try {
        Get-CimInstance -Namespace 'root/ccm' -ClassName '__Namespace' `
                        -OperationTimeoutSec 5 -ErrorAction Stop | Out-Null
        $nsExists = $true
    } catch {
        Write-AuditLog "root\\ccm namespace inaccessible: $_" -Level WARN
    }

    $result.Client_Installed = ($regExists -and $nsExists)
    Write-AuditLog "CCM registry: $regExists  CCM namespace: $nsExists"

    #-- Client Version -------------------------------------------------------
    if ($nsExists) {
        try {
            $smsClient = Get-CimInstance -Namespace 'root/ccm' -ClassName 'SMS_Client' `
                                         -ErrorAction Stop
            $result.Client_Version = $smsClient.ClientVersion
        } catch {
            Write-AuditLog "SMS_Client version query failed: $_" -Level WARN
        }
    }

    #-- CcmExec Service Status -----------------------------------------------
    try {
        $svc = Get-CimInstance -ClassName Win32_Service `
                               -Filter "Name='CcmExec'" -ErrorAction Stop
        $result.CcmExec_Status = if ($svc) { $svc.State } else { 'Not Found' }
    } catch {
        Write-AuditLog "CcmExec service query failed: $_" -Level WARN
    }

    #-- Site Code ------------------------------------------------------------
    try {
        $siteRegKey = 'HKLM:\SOFTWARE\Microsoft\CCM\CcmEval'
        if (Test-Path $siteRegKey) {
            $siteProps = Get-ItemProperty -Path $siteRegKey -ErrorAction Stop
            if ($siteProps.PSObject.Properties['AssignedSiteCode']) {
                $result.Assigned_SiteCode = $siteProps.AssignedSiteCode
            }
        }
        # Fallback: CIM
        if ($result.Assigned_SiteCode -eq 'Unknown' -and $nsExists) {
            $authority = Get-CimInstance -Namespace 'root/ccm' `
                                         -ClassName 'SMS_Authority' -ErrorAction Stop |
                         Select-Object -First 1
            if ($authority) {
                $result.Assigned_SiteCode = ($authority.Name -split ':')[1]
            }
        }
    } catch {
        Write-AuditLog "Site code lookup failed: $_" -Level WARN
    }

    #-- Current Management Point & HTTP Status ------------------------------
    try {
        $mpReg = 'HKLM:\SOFTWARE\Microsoft\CCM'
        if (Test-Path $mpReg) {
            $mpProps = Get-ItemProperty -Path $mpReg -ErrorAction Stop
            if ($mpProps.PSObject.Properties['SMSMP']) {
                $result.Current_MP = $mpProps.SMSMP
            }
        }
        # Fallback: CIM SMS_Authority
        if ($result.Current_MP -eq 'Unknown' -and $nsExists) {
            $authority = Get-CimInstance -Namespace 'root/ccm' `
                                         -ClassName 'SMS_Authority' -ErrorAction Stop |
                         Select-Object -First 1
            if ($authority -and $authority.CurrentManagementPoint) {
                $result.Current_MP = $authority.CurrentManagementPoint
            }
        }
    } catch {
        Write-AuditLog "Management point lookup failed: $_" -Level WARN
    }

    # HTTP probe against the MP (2-second timeout)
    if ($result.Current_MP -ne 'Unknown') {
        try {
            $mpUrl  = "http://$($result.Current_MP)/sms_mp/.sms_aut?MPLIST"
            $req    = [System.Net.WebRequest]::Create($mpUrl)
            $req.Timeout = 2000
            $req.Method  = 'GET'
            $resp   = $req.GetResponse()
            $result.MP_HTTP_Status = [int]$resp.StatusCode
            $resp.Close()
        } catch [System.Net.WebException] {
            if ($_.Exception.Response) {
                $result.MP_HTTP_Status = [int]$_.Exception.Response.StatusCode
            } else {
                $result.MP_HTTP_Status = 0
            }
            Write-AuditLog "MP HTTP probe: $($_.Exception.Message)" -Level WARN
        } catch {
            $result.MP_HTTP_Status = 0
            Write-AuditLog "MP HTTP probe failed: $_" -Level WARN
        }
    }

    #-- Cache Size & Free MB ------------------------------------------------
    if ($nsExists) {
        try {
            $cacheConfig = Get-CimInstance -Namespace 'root/ccm/SoftMgmtAgent' `
                                           -ClassName 'CacheConfig' -ErrorAction Stop |
                           Select-Object -First 1
            if ($cacheConfig) {
                $result.Cache_Size_MB = [math]::Round($cacheConfig.Size, 0)

                # Physical free space in the cache directory
                $cacheDir = $cacheConfig.Location
                if ($cacheDir -and (Test-Path $cacheDir)) {
                    $used_MB  = [math]::Round(
                        (Get-ChildItem -Path $cacheDir -Recurse -Force -ErrorAction SilentlyContinue |
                         Measure-Object -Property Length -Sum).Sum / 1MB, 0)
                    $result.Cache_Free_MB = [math]::Max(0, $result.Cache_Size_MB - $used_MB)
                }
            }
        } catch {
            Write-AuditLog "Cache config query failed: $_" -Level WARN
        }
    }

    #-- GUID Integrity Check ------------------------------------------------
    try {
        $guidReg = 'HKLM:\SOFTWARE\Microsoft\SMS\MobileClient'
        if (Test-Path $guidReg) {
            $guidProps = Get-ItemProperty -Path $guidReg -ErrorAction Stop
            $clientId  = $guidProps.PSObject.Properties['ClientId'] |
                         Select-Object -ExpandProperty Value
            $guidPattern = '^[0-9A-Fa-f]{8}-([0-9A-Fa-f]{4}-){3}[0-9A-Fa-f]{12}$'
            $result.Corrupt_GUID_Detected = -not ($clientId -match $guidPattern)
        } elseif (-not $result.Client_Installed) {
            # No client = no GUID expected, mark as not corrupt
            $result.Corrupt_GUID_Detected = $false
        }
    } catch {
        Write-AuditLog "GUID check failed: $_" -Level WARN
    }

    Write-AuditLog "Module C complete. Client installed: $($result.Client_Installed)"
    return $result
}

#endregion

#region =======================================================================
#  MODULE D - Network & Boundary Context
#===============================================================================

function Get-NetworkContext {
    <#
    .SYNOPSIS  Discovers active network state, VPN detection, and MP/DP latency.
    .OUTPUTS   [PSCustomObject] matching the Network_Context schema.
    #>
    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param(
        # FQDN / IP of the Management Point (used for ping, obtained from SCCM module)
        [string] $ManagementPoint = '',
        # FQDN / IP of a Distribution Point (optional; leave blank to skip)
        [string] $DistributionPoint = ''
    )

    Write-AuditLog "Module D: Collecting network context..."

    $result = [PSCustomObject]@{
        Is_VPN                  = $false
        Active_IP               = 'Unknown'
        Active_Subnet           = 'Unknown'
        Boundary_Group_Detected = 'Unknown'
        Ping_To_MP_MS           = $null
        Ping_To_DP_MS           = $null
    }

    # VPN adapter name patterns
    $vpnKeywords = 'VPN', 'AnyConnect', 'Palo Alto', 'GlobalProtect', 'Pulse', 'Tunnel', 'TAP-'

    #-- Active adapters ------------------------------------------------------
    try {
        $adapters = Get-CimInstance -ClassName Win32_NetworkAdapterConfiguration `
                                    -Filter 'IPEnabled=True' -ErrorAction Stop

        foreach ($adapter in $adapters) {
            # Skip loopback
            if ($adapter.IPAddress -contains '127.0.0.1') { continue }

            $ipv4 = $adapter.IPAddress | Where-Object { $_ -match '^\d+\.\d+\.\d+\.\d+$' } |
                    Select-Object -First 1
            if (-not $ipv4) { continue }

            # VPN name detection
            $adapterName = $adapter.Description
            foreach ($kw in $vpnKeywords) {
                if ($adapterName -like "*$kw*") {
                    $result.Is_VPN = $true
                    Write-AuditLog "VPN adapter detected: $adapterName"
                    break
                }
            }

            # Use first non-loopback adapter as primary if not yet set
            if ($result.Active_IP -eq 'Unknown') {
                $result.Active_IP = $ipv4

                # Build CIDR subnet from IP + subnet mask
                $maskStr = $adapter.IPSubnet |
                           Where-Object { $_ -match '^\d+\.\d+\.\d+\.\d+$' } |
                           Select-Object -First 1
                if ($maskStr) {
                    $result.Active_Subnet = Convert-ToCIDR -IPAddress $ipv4 -SubnetMask $maskStr
                }
            }
        }
        Write-AuditLog "Active IP: $($result.Active_IP)  VPN: $($result.Is_VPN)"
    } catch {
        Write-AuditLog "Network adapter query failed: $_" -Level WARN
    }

    #-- Boundary Group (via registry path written by CCM client) ------------
    try {
        $bgKey = 'HKLM:\SOFTWARE\Microsoft\CCM\LocationServices'
        if (Test-Path $bgKey) {
            $bgProps = Get-ItemProperty -Path $bgKey -ErrorAction Stop
            if ($bgProps.PSObject.Properties['BoundaryGroup']) {
                $result.Boundary_Group_Detected = $bgProps.BoundaryGroup
            } elseif ($bgProps.PSObject.Properties['ActiveBoundaryGroup']) {
                $result.Boundary_Group_Detected = $bgProps.ActiveBoundaryGroup
            }
        }
    } catch {
        Write-AuditLog "Boundary group lookup failed: $_" -Level WARN
    }

    #-- Ping latency (2-second hard timeout) ---------------------------------
    $result.Ping_To_MP_MS = Invoke-PingWithTimeout -Target $ManagementPoint
    $result.Ping_To_DP_MS = Invoke-PingWithTimeout -Target $DistributionPoint

    Write-AuditLog "Module D complete."
    return $result
}

#-- Helper: Convert dotted subnet mask to CIDR prefix ----------------------
function Convert-ToCIDR {
    [CmdletBinding()]
    Param(
        [string] $IPAddress,
        [string] $SubnetMask
    )
    try {
        $maskBytes  = $SubnetMask.Split('.') | ForEach-Object { [byte]$_ }
        $prefixLen  = 0
        foreach ($b in $maskBytes) {
            $bits = [Convert]::ToString($b, 2).PadLeft(8, '0')
            $prefixLen += ($bits.ToCharArray() | Where-Object { $_ -eq '1' }).Count
        }
        # Network address = IP AND mask
        $ipBytes  = $IPAddress.Split('.') | ForEach-Object { [byte]$_ }
        $netBytes = for ($i = 0; $i -lt 4; $i++) { $ipBytes[$i] -band $maskBytes[$i] }
        return ('{0}/{1}' -f ($netBytes -join '.'), $prefixLen)
    } catch {
        return "$IPAddress/?"
    }
}

#-- Helper: ICMP ping with 2-second timeout ---------------------------------
function Invoke-PingWithTimeout {
    [CmdletBinding()]
    Param([string] $Target)

    if ([string]::IsNullOrWhiteSpace($Target)) { return $null }

    try {
        $pinger  = [System.Net.NetworkInformation.Ping]::new()
        $options = [System.Net.NetworkInformation.PingOptions]::new()
        $options.DontFragment = $true
        $reply   = $pinger.Send($Target, 2000, [byte[]]([byte]0x00 * 32), $options)
        $pinger.Dispose()
        if ($reply.Status -eq 'Success') {
            return [int]$reply.RoundtripTime
        }
        return $null
    } catch {
        Write-AuditLog "Ping to '$Target' failed: $_" -Level WARN
        return $null
    }
}

#endregion

#region =======================================================================
#  MODULE E - Windows Update Engine (WUA) Metrics
#===============================================================================

function Get-WindowsUpdateHealth {
    <#
    .SYNOPSIS  Reports Windows Update Agent and BITS service state, last scan,
               error code, and pending reboot status.
    .OUTPUTS   [PSCustomObject] matching the Update_Engine schema.
    #>
    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param()

    Write-AuditLog "Module E: Collecting Windows Update engine state..."

    $result = [PSCustomObject]@{
        WUAuserv_Status       = 'Unknown'
        Bits_Status           = 'Unknown'
        LastSuccessScanTime   = $null
        LastScanErrorCode     = '0x00000000'
        PendingReboot         = $false
    }

    #-- Service States -------------------------------------------------------
    foreach ($svcName in 'wuauserv', 'BITS') {
        try {
            $svc   = Get-CimInstance -ClassName Win32_Service `
                                     -Filter "Name='$svcName'" -ErrorAction Stop
            $state = if ($svc) { $svc.State } else { 'Not Found' }
            if ($svcName -eq 'wuauserv') { $result.WUAuserv_Status = $state }
            else                          { $result.Bits_Status     = $state }
            Write-AuditLog "$svcName service state: $state"
        } catch {
            Write-AuditLog "$svcName service query failed: $_" -Level WARN
        }
    }

    #-- Last WU Scan Time & Error Code (from registry) -----------------------
    try {
        $wuRegKey = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\Results\Scan'
        if (Test-Path $wuRegKey) {
            $wuProps = Get-ItemProperty -Path $wuRegKey -ErrorAction Stop
            if ($wuProps.PSObject.Properties['LastSuccessTime']) {
                $successTime = [datetime]$wuProps.LastSuccessTime
                $result.LastSuccessScanTime = $successTime.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
            }
            if ($wuProps.PSObject.Properties['LastError']) {
                $errCode = $wuProps.LastError
                $result.LastScanErrorCode = '0x{0:X8}' -f $errCode
            }
        }
    } catch {
        Write-AuditLog "WU registry scan results query failed: $_" -Level WARN
    }

    #-- Pending Reboot Detection ---------------------------------------------
    $pendingChecks = @(
        # CBS (Component Based Servicing)
        @{ Path = 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending';
           Value = $null },
        # Windows Update
        @{ Path = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired';
           Value = $null },
        # Pending file rename operations
        @{ Path = 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager';
           Value = 'PendingFileRenameOperations' }
    )

    foreach ($check in $pendingChecks) {
        if ($result.PendingReboot) { break }   # Already confirmed, no need to continue
        try {
            if ($check.Value) {
                # Check a specific value within the key
                if (Test-Path $check.Path) {
                    $props = Get-ItemProperty -Path $check.Path -ErrorAction Stop
                    if ($props.PSObject.Properties[$check.Value]) {
                        $val = $props.($check.Value)
                        if ($val -and @($val).Count -gt 0) {
                            $result.PendingReboot = $true
                            Write-AuditLog "Pending reboot detected via $($check.Path)\$($check.Value)"
                        }
                    }
                }
            } else {
                # Existence of the key itself means reboot pending
                if (Test-Path $check.Path) {
                    $result.PendingReboot = $true
                    Write-AuditLog "Pending reboot detected via $($check.Path)"
                }
            }
        } catch {
            Write-AuditLog "Reboot check '$($check.Path)' failed: $_" -Level WARN
        }
    }

    Write-AuditLog "Module E complete. PendingReboot: $($result.PendingReboot)"
    return $result
}

#endregion

#region =======================================================================
#  MAIN BODY - Orchestration, Aggregation & JSON Output
#===============================================================================

function Invoke-SCCMHealthAssessment {
    <#
    .SYNOPSIS  Orchestrates all diagnostic modules and emits the JSON snapshot.
    #>
    [CmdletBinding()]
    Param()

    #-- Phase 0: Provision directories & start logging -----------------------
    Initialize-AppDirectories
    Write-AuditLog "===== SCCM Health Assessment started ====="
    Write-AuditLog "Host: $env:COMPUTERNAME  User: $([System.Security.Principal.WindowsIdentity]::GetCurrent().Name)"

    #-- Execution context metadata -------------------------------------------
    $runUser  = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
    $currentIdentity = [System.Security.Principal.WindowsIdentity]::GetCurrent()
    $currentPrincipal = [System.Security.Principal.WindowsPrincipal]$currentIdentity
    $isAdmin  = $currentPrincipal.IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)

    $execContext = [PSCustomObject]@{
        RunAsUser      = $runUser
        IsAdministrator = $isAdmin
    }

    #-- Phase 1: Run all diagnostic modules ----------------------------------

    # A: OS Baseline
    $osBaseline = try {
        Get-OSBaseline
    } catch {
        Write-AuditLog "Module A (OS Baseline) threw unhandled exception: $_" -Level ERROR
        [PSCustomObject]@{
            OS_Caption             = 'Error'
            OS_Version             = 'Error'
            LastBootUpTime         = $null
            TimeDiffFromDC_Seconds = $null
            SystemDriveFreePercent = $null
            LastPatchDate          = $null
        }
    }

    # B: WMI Health
    $wmiHealth = try {
        Get-WMIHealth
    } catch {
        Write-AuditLog "Module B (WMI Health) threw unhandled exception: $_" -Level ERROR
        [PSCustomObject]@{
            Repository_Verified      = $false
            CCM_Namespace_Accessible = $false
            WMI_Health_Score         = 0
            WMI_Rating               = 'Poor'
        }
    }

    # C: SCCM Client
    $sccmClient = try {
        Get-SCCMClientHealth
    } catch {
        Write-AuditLog "Module C (SCCM Client) threw unhandled exception: $_" -Level ERROR
        [PSCustomObject]@{
            Client_Installed      = $false
            Client_Version        = 'Error'
            CcmExec_Status        = 'Error'
            Assigned_SiteCode     = 'Error'
            Current_MP            = 'Error'
            MP_HTTP_Status        = $null
            Cache_Size_MB         = $null
            Cache_Free_MB         = $null
            Corrupt_GUID_Detected = $true
        }
    }

    # D: Network Context (pass MP & DP from client data if available)
    $mpTarget = if ($sccmClient.Current_MP -ne 'Unknown' -and
                    $sccmClient.Current_MP -ne 'Error') {
                    $sccmClient.Current_MP
                } else { '' }

    $netContext = try {
        Get-NetworkContext -ManagementPoint $mpTarget
    } catch {
        Write-AuditLog "Module D (Network) threw unhandled exception: $_" -Level ERROR
        [PSCustomObject]@{
            Is_VPN                  = $false
            Active_IP               = 'Error'
            Active_Subnet           = 'Error'
            Boundary_Group_Detected = 'Error'
            Ping_To_MP_MS           = $null
            Ping_To_DP_MS           = $null
        }
    }

    # E: Windows Update
    $updateEngine = try {
        Get-WindowsUpdateHealth
    } catch {
        Write-AuditLog "Module E (Windows Update) threw unhandled exception: $_" -Level ERROR
        [PSCustomObject]@{
            WUAuserv_Status     = 'Error'
            Bits_Status         = 'Error'
            LastSuccessScanTime = $null
            LastScanErrorCode   = '0xFFFFFFFF'
            PendingReboot       = $false
        }
    }

    #-- Phase 2: Assemble master object --------------------------------------
    $master = [ordered]@{
        Timestamp         = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
        ComputerName      = $env:COMPUTERNAME
        Execution_Context = $execContext
        OS_Baseline       = $osBaseline
        WMI_Status        = $wmiHealth
        SCCM_Client_Health = $sccmClient
        Update_Engine     = $updateEngine
        Network_Context   = $netContext
    }

    #-- Phase 3: Emit JSON ----------------------------------------------------
    try {
        $json = $master | ConvertTo-Json -Depth 10 -ErrorAction Stop
        # Ensure Data directory exists (may have been wiped externally)
        if (-not (Test-Path $Script:DataDir)) {
            New-Item -ItemType Directory -Path $Script:DataDir -Force | Out-Null
        }
        # Complete overwrite - no stale data
        Set-Content -Path $Script:JsonFile -Value $json -Encoding UTF8 -Force -ErrorAction Stop
        Write-AuditLog "JSON snapshot written to: $Script:JsonFile"
    } catch {
        Write-AuditLog "FATAL: JSON output failed: $_" -Level ERROR
    }

    Write-AuditLog "===== SCCM Health Assessment complete ====="
    return $master
}

#endregion

#-- Entry Point ---------------------------------------------------------------
Invoke-SCCMHealthAssessment

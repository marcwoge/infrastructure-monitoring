# SPDX-License-Identifier: AGPL-3.0-only
# Ironwatch agent installer for Windows Server, served by @URL@
#
# Elevated PowerShell:
#   & ([scriptblock]::Create((irm @URL@/install/windows.ps1))) -Token iw_... -Site hq -WazuhPassword ...
#
# -WazuhPassword is the enrollment password of the security module (Wazuh); the web UI inserts it into the
# install command. The Wazuh agent joins the group of the token's tenant.
# Optional: -NoWazuh skips the security agent. For GPO rollout, save this script
# and run it as a computer startup script with the same parameters.
param(
    [Parameter(Mandatory)] [string] $Token,
    [string] $Site = "",
    [string] $WazuhPassword = "",
    [switch] $NoWazuh
)

$ErrorActionPreference = "Stop"
$Url = "@URL@"
$WazuhManager = "@WAZUH_MANAGER@"
$AlloyVersion = "@ALLOY_VERSION@"
$WazuhVersion = "@WAZUH_VERSION@"
$InstallWazuh = ("@WAZUH_DEFAULT@" -eq "1") -and -not $NoWazuh
# SHA-256 of the pinned installers (see AlloyVersion in backend/internal/installer/installer.go to update them)
$AlloyZipSha256 = "@ALLOY_ZIP_SHA256@"
$AlloyExeSha256 = "@ALLOY_EXE_SHA256@"
$WazuhMsiSha256 = "@WAZUH_MSI_SHA256@"

if ("@PLAIN_HTTP@" -eq "1") {
    Write-Warning "$Url uses plain HTTP on a public address - this script and the agent token travel unencrypted and can be read or altered on the way. Put a TLS proxy in front of Ironwatch (https://)."
}

# Refuses a downloaded installer unless its SHA-256 matches the pinned sum; also reports the Authenticode
# signature (the pinned sum is decisive, the signature check only warns: offline systems may not verify it).
function Assert-Installer([string] $Path, [string] $Sha256, [string] $Publisher) {
    if ($Sha256 -notmatch '^[0-9a-f]{64}$') { Remove-Item -Force -ErrorAction SilentlyContinue $Path; throw "No checksum pinned for $(Split-Path -Leaf $Path) - installer not run." }
    $got = (Get-FileHash -Algorithm SHA256 -LiteralPath $Path).Hash.ToLowerInvariant()
    if ($got -ne $Sha256) {
        Remove-Item -Force -ErrorAction SilentlyContinue $Path
        throw "Checksum of $(Split-Path -Leaf $Path) does not match (expected $Sha256, got $got) - installer not run."
    }
    if ($Publisher) {
        $sig = Get-AuthenticodeSignature -LiteralPath $Path
        if ($sig.Status -ne "Valid" -or $sig.SignerCertificate.Subject -notmatch [regex]::Escape($Publisher)) {
            Write-Warning "Authenticode signature of $(Split-Path -Leaf $Path): $($sig.Status) $($sig.SignerCertificate.Subject) (expected $Publisher; the checksum matched)"
        }
    }
}

$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw "Please run in an elevated PowerShell." }
if ($Token -notmatch '^iw_[0-9a-f]{48}$') { throw "Token missing or invalid (create one in the web UI)." }
if ($Site -and $Site -notmatch '^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$') { throw "Site may contain A-Z a-z 0-9 . _ -" }

[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
$ProgressPreference = "SilentlyContinue"
if ($InstallWazuh -and $WazuhManager) {
    if ($WazuhPassword -notmatch '^[A-Za-z0-9._-]{8,128}$') {
        throw "WazuhPassword missing or invalid: copy the install command with the enrollment password from the web UI, or skip the security agent with -NoWazuh."
    }
    # Wazuh agent group of the token's tenant
    $WazuhGroup = (Invoke-RestMethod -UseBasicParsing -TimeoutSec 30 -Headers @{ Authorization = "Bearer $Token" } "$Url/agent/wazuh").group
    if ($WazuhGroup -notmatch '^ironwatch-[a-z0-9-]{1,63}$') { throw "Ironwatch did not name a Wazuh agent group (token revoked, or security module switched off?)" }
}
# --- configuration: only the import, everything else comes from Ironwatch ---
$dir = Join-Path $env:ProgramData "Ironwatch"
New-Item -ItemType Directory -Force $dir | Out-Null
# Only SYSTEM and Administrators (by SID: group names are localized, e.g. "Administratoren"), owner
# Administrators, no inherited or pre-existing entries - the folder holds the agent token.
$acl = New-Object System.Security.AccessControl.DirectorySecurity
$acl.SetOwner((New-Object System.Security.Principal.SecurityIdentifier("S-1-5-32-544")))
$acl.SetAccessRuleProtection($true, $false)
foreach ($sid in @("S-1-5-18", "S-1-5-32-544")) {
    $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule(
        (New-Object System.Security.Principal.SecurityIdentifier($sid)), "FullControl", "ContainerInherit,ObjectInherit", "None", "Allow")))
}
Set-Acl -LiteralPath $dir -AclObject $acl
# Downloads go to a fresh directory below the protected one: as a startup script (SYSTEM), $env:TEMP is
# C:\Windows\Temp, where any local user could pre-create the folder and swap the installers before they run.
$work = Join-Path $dir ("install-" + [guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory $work | Out-Null
$utf8 = New-Object Text.UTF8Encoding($false)
[IO.File]::WriteAllText((Join-Path $dir "token"), $Token, $utf8)
[IO.File]::WriteAllText((Join-Path $dir "module-url"), "$Url/agent/module?role=server&site=$Site&os=windows", $utf8)
# The configuration (an Alloy module) is fetched every minute by a scheduled task and kept on disk:
# Alloy starts and keeps running with the last module while Ironwatch is unreachable.
$updater = @'
# Ironwatch agent: fetch this agent's configuration. On any error the last module stays in place.
$dir = Join-Path $env:ProgramData "Ironwatch"
$out = Join-Path $dir "module.alloy"
$tmp = "$out.new"
try {
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
    # services on this system, offered in Ironwatch for monitoring with one click (only names are sent)
    $found = @()
    $services = Get-Service -ErrorAction SilentlyContinue | Where-Object { $_.Status -eq "Running" } | ForEach-Object { $_.Name }
    if ($services -contains "W3SVC") { $found += "iis" }
    if ($services | Where-Object { $_ -eq "MSSQLSERVER" -or $_ -like 'MSSQL$*' }) { $found += "mssql" }
    if ($services | Where-Object { $_ -like "MySQL*" -or $_ -like "MariaDB*" }) { $found += "mysql" }
    if ($services | Where-Object { $_ -like "postgresql*" }) { $found += "postgres" }
    if ($services | Where-Object { $_ -like "Redis*" -or $_ -like "Memurai*" }) { $found += "redis" }
    if ($services | Where-Object { $_ -like "MongoDB*" }) { $found += "mongodb" }
    # disks and Storage Spaces (module "Disk and RAID health"): a storage pool or a physical disk that is not virtual
    # (Get-StoragePool reports "no objects found" as an error on systems without a pool)
    try {
        $pools = @(Get-StoragePool -IsPrimordial $false -ErrorAction SilentlyContinue)
        $disks = @(Get-PhysicalDisk -ErrorAction Stop | Where-Object {
            [string]$_.BusType -match '^(SATA|SAS|NVMe|ATA|RAID|SCSI)$' -and "$($_.FriendlyName) $($_.Model)" -notmatch 'Virtual|QEMU|VBOX|Xen' })
        if ($pools.Count -gt 0 -or $disks.Count -gt 0) { $found += "disks" }
    } catch { }
    # Windows server roles (module "Windows server roles"): installed when the role's service exists, running or not
    $installed = @(Get-Service -ErrorAction SilentlyContinue | ForEach-Object { $_.Name })
    if ($installed -contains "NTDS") { $found += "adds" }
    if ($installed -contains "DNS") { $found += "windns" }
    if ($installed -contains "DHCPServer") { $found += "windhcp" }
    if ($installed -contains "vmms") { $found += "hyperv" }
    $url = [IO.File]::ReadAllText((Join-Path $dir "module-url")).Trim() + "&id=" + [Uri]::EscapeDataString([Net.Dns]::GetHostName()) + "&found=" + ($found -join ",")
    $token = [IO.File]::ReadAllText((Join-Path $dir "token")).Trim()
    # Agent key (since Ironwatch 0.1.17): issued on the first fetch, it binds this host name to this system -
    # other systems with the same token cannot fetch this configuration. Until then "new" asks for one.
    $keyFile = Join-Path $dir "agent-key"
    $key = "new"
    if (Test-Path $keyFile) { $k = [IO.File]::ReadAllText($keyFile).Trim(); if ($k) { $key = $k } }
    $r = Invoke-WebRequest -UseBasicParsing -TimeoutSec 30 -Headers @{ Authorization = "Bearer $token"; "X-Ironwatch-Agent-Key" = $key } -OutFile $tmp -PassThru $url
    $issued = @($r.Headers["X-Ironwatch-Agent-Key"])[0]
    if ($issued -match '^ik_[0-9a-f]{48}$') { [IO.File]::WriteAllText($keyFile, $issued) }
    $new = [IO.File]::ReadAllText($tmp)
    if (-not $new.StartsWith('declare "agent"')) { throw "unexpected response" }
    if ((Test-Path $out) -and ([IO.File]::ReadAllText($out) -eq $new)) { Remove-Item -Force $tmp } else { Move-Item -Force $tmp $out }
} catch {
    Remove-Item -Force -ErrorAction SilentlyContinue $tmp
    Write-Warning "Ironwatch not reachable - the agent keeps running with its last configuration: $_"
    if (-not (Test-Path $out)) { exit 1 }
}
'@
$updaterPath = Join-Path $dir "update-module.ps1"
[IO.File]::WriteAllText($updaterPath, $updater, $utf8)
& powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $updaterPath
if ($LASTEXITCODE -ne 0) { throw "Could not fetch the agent configuration from $Url" }
# Module "Disk and RAID health": physical disks (health, reliability counters) and Storage Spaces, read every 5 minutes
# by a scheduled task and written for the agent's textfile collector - only while the module is assigned.
$diskHealth = @'
# Ironwatch agent, module "Disk and RAID health": health of the physical disks (Get-PhysicalDisk, reliability counters)
# and Storage Spaces (pools, virtual disks), written for the agent into C:\ProgramData\Ironwatch\textfile.
$dir = Join-Path $env:ProgramData "Ironwatch"
$outDir = Join-Path $dir "textfile"
$out = Join-Path $outDir "disk-health.prom"
$module = Join-Path $dir "module.alloy"
# nothing to do while the module is not assigned (its configuration reads this directory)
if (-not ((Test-Path $module) -and [IO.File]::ReadAllText($module).Contains("Ironwatch/textfile"))) {
    Remove-Item -Force -ErrorAction SilentlyContinue $out
    exit 0
}
New-Item -ItemType Directory -Force $outDir | Out-Null
$inv = [Globalization.CultureInfo]::InvariantCulture
$metrics = [ordered]@{}
function Add-Metric([string] $Name, [string] $Labels, $Value) {
    if (-not $metrics.Contains($Name)) { $metrics[$Name] = New-Object System.Collections.Generic.List[string] }
    $metrics[$Name].Add([string]::Format($inv, '{0}{{{1}}} {2}', $Name, $Labels, $Value))
}
# label values: backslashes and quotes replaced, as on Linux
function Format-Label($Value) { ([string]$Value -replace '[\x00-\x1f]', '' -replace '\\', '/' -replace '"', "'").Trim() }
# the Storage cmdlets return names (Healthy) or, on some systems, the numbers behind them
function Get-Health($Value) { switch ([string]$Value) { "0" { "Healthy" } "1" { "Warning" } "2" { "Unhealthy" } "5" { "Unknown" } default { [string]$Value } } }
try {
    foreach ($d in @(Get-PhysicalDisk -ErrorAction Stop)) {
        # serial: the identity of the disk, which stays when the device numbers change (alerts on growing error counts
        # compare per serial); the unique ID or the device number when there is none
        $serial = Format-Label $d.SerialNumber
        if (-not $serial) { $serial = Format-Label $d.UniqueId }
        if (-not $serial) { $serial = "disk$($d.DeviceId)" }
        $l = 'device="disk{0}",serial="{1}"' -f $d.DeviceId, $serial
        $type = "unknown"
        if ([string]$d.BusType -eq "NVMe") { $type = "nvme" } elseif ([string]$d.MediaType -eq "SSD") { $type = "ssd" } elseif ([string]$d.MediaType -eq "HDD") { $type = "hdd" }
        Add-Metric "ironwatch_disk_info" ('{0},type="{1}",model="{2}"' -f $l, $type, (Format-Label $d.FriendlyName)) 1
        $health = Get-Health $d.HealthStatus
        $ops = @($d.OperationalStatus | ForEach-Object { [string]$_ })
        Add-Metric "ironwatch_disk_smart_failed" $l ([int]($health -eq "Unhealthy"))
        # Warning: the disk predicts its failure (SMART threshold exceeded)
        Add-Metric "ironwatch_disk_prefail" $l ([int](($health -eq "Warning") -or ($ops -contains "Predictive Failure")))
        $r = $d | Get-StorageReliabilityCounter -ErrorAction SilentlyContinue
        if ($r) {
            if ($r.Temperature -gt 0) { Add-Metric "ironwatch_disk_temperature_celsius" $l $r.Temperature }
            if ($null -ne $r.Wear -and ($type -eq "ssd" -or $type -eq "nvme")) { Add-Metric "ironwatch_disk_wear_percent" $l $r.Wear }
            if ($null -ne $r.PowerOnHours) { Add-Metric "ironwatch_disk_power_on_hours" $l $r.PowerOnHours }
            if ($null -ne $r.ReadErrorsUncorrected -or $null -ne $r.WriteErrorsUncorrected) {
                Add-Metric "ironwatch_disk_media_errors" $l ([long]$r.ReadErrorsUncorrected + [long]$r.WriteErrorsUncorrected)
            }
        }
    }
} catch { }
try {
    $jobs = @(Get-StorageJob -ErrorAction SilentlyContinue | Where-Object { [string]$_.JobState -eq "Running" })
    foreach ($v in @(Get-VirtualDisk -ErrorAction SilentlyContinue)) {
        $l = 'array="{0}",kind="storage_space"' -f (Format-Label $v.FriendlyName)
        $health = Get-Health $v.HealthStatus
        $ops = @($v.OperationalStatus | ForEach-Object { [string]$_ })
        # In Service: Storage Spaces repairs (regenerates) the virtual disk
        $rebuild = [int](@($ops | Where-Object { $_ -match '^(InService|In Service|11)$' }).Count -gt 0)
        Add-Metric "ironwatch_raid_info" ('{0},level="{1}",state="{2}"' -f $l, (Format-Label $v.ResiliencySettingName).ToLowerInvariant(), (Format-Label $health)) 1
        Add-Metric "ironwatch_raid_degraded" $l ([int]($health -ne "Healthy"))
        Add-Metric "ironwatch_raid_rebuilding" $l $rebuild
        if ($rebuild -and $jobs.Count -gt 0) { Add-Metric "ironwatch_raid_rebuild_progress_percent" $l ([math]::Round(($jobs | Measure-Object PercentComplete -Average).Average, 1)) }
    }
    foreach ($p in @(Get-StoragePool -IsPrimordial $false -ErrorAction SilentlyContinue)) {
        $l = 'array="{0}",kind="storage_pool"' -f (Format-Label $p.FriendlyName)
        $health = Get-Health $p.HealthStatus
        Add-Metric "ironwatch_raid_info" ('{0},level="pool",state="{1}"' -f $l, (Format-Label $health)) 1
        Add-Metric "ironwatch_raid_degraded" $l ([int]($health -ne "Healthy"))
        Add-Metric "ironwatch_raid_rebuilding" $l 0
    }
} catch { }
Add-Metric "ironwatch_disk_health_last_run_timestamp_seconds" "" ([DateTimeOffset]::UtcNow.ToUnixTimeSeconds())
$text = New-Object Text.StringBuilder
foreach ($name in $metrics.Keys) {
    [void]$text.Append("# TYPE $name gauge`n")
    foreach ($line in $metrics[$name]) { [void]$text.Append($line.Replace("{}", "") + "`n") }
}
$tmp = "$out.new"
[IO.File]::WriteAllText($tmp, $text.ToString(), (New-Object Text.UTF8Encoding($false)))
Move-Item -Force $tmp $out
'@
$diskHealthPath = Join-Path $dir "disk-health.ps1"
[IO.File]::WriteAllText($diskHealthPath, $diskHealth, $utf8)
$diskAction = New-ScheduledTaskAction -Execute "powershell.exe" -Argument "-NoProfile -NonInteractive -WindowStyle Hidden -ExecutionPolicy Bypass -File `"$diskHealthPath`""
$diskTriggers = @((New-ScheduledTaskTrigger -AtStartup), (New-ScheduledTaskTrigger -Once -At (Get-Date) -RepetitionInterval (New-TimeSpan -Minutes 5)))
$diskSettings = New-ScheduledTaskSettingsSet -ExecutionTimeLimit (New-TimeSpan -Minutes 4) -MultipleInstances IgnoreNew -StartWhenAvailable
Register-ScheduledTask -TaskName "Ironwatch disk health" -Action $diskAction -Trigger $diskTriggers -Settings $diskSettings -User "SYSTEM" -RunLevel Highest -Force | Out-Null
# Modules "Active Directory", "DNS server", "DHCP server" and "Hyper-V": read every 5 minutes by a scheduled task
# (strictly read-only, each query with a time limit) and written for the agent's textfile collector - only the roles
# assigned to this server.
$serverRoles = @'
# Ironwatch agent, module "Windows server roles": Active Directory, DNS server, DHCP server and Hyper-V, read every
# 5 minutes as SYSTEM and written for the agent into C:\ProgramData\Ironwatch\roles. Strictly read-only: it only
# queries (repadmin /showrepl, w32tm /stripchart, CIM, the roles' Get-* cmdlets), each with a time limit, and only
# the roles assigned in Ironwatch (the agent's configuration names them in a line "// ironwatch-roles: ...").
# -Fixture <file>: for tests only - formats the values of a JSON file (as Get-RoleData collects them) to stdout.
param([string] $Fixture = "")
$inv = [Globalization.CultureInfo]::InvariantCulture

# label values: control characters removed, backslashes and quotes replaced (as by the disk health helper)
function Format-Label($Value) { ([string]$Value -replace '[\x00-\x1f]', '' -replace '\\', '/' -replace '"', "'").Trim() }

# Runs a script block in a runspace of its own and gives up after $Seconds: a hanging CIM or directory query must not
# hold up the other roles. Returns the output, or nothing on timeout or error.
function Invoke-Limited([scriptblock] $Block, [int] $Seconds) {
    $ps = [powershell]::Create()
    try {
        [void]$ps.AddScript($Block.ToString())
        $async = $ps.BeginInvoke()
        if (-not $async.AsyncWaitHandle.WaitOne($Seconds * 1000)) { [void]$ps.BeginStop($null, $null); return }
        $ps.EndInvoke($async)
        $ps.Dispose()
    } catch { }
}

# Runs a program with a time limit (killed when it takes longer); returns its exit code and output, or nothing.
function Invoke-Tool([string] $File, [string] $Arguments, [int] $Seconds) {
    try {
        $psi = New-Object Diagnostics.ProcessStartInfo $File, $Arguments
        $psi.UseShellExecute = $false
        $psi.RedirectStandardOutput = $true
        $psi.RedirectStandardError = $true
        $psi.CreateNoWindow = $true
        $psi.StandardOutputEncoding = [Text.Encoding]::GetEncoding([Globalization.CultureInfo]::CurrentCulture.TextInfo.OEMCodePage)
        $p = [Diagnostics.Process]::Start($psi)
        $stdout = $p.StandardOutput.ReadToEndAsync()
        $null = $p.StandardError.ReadToEndAsync()
        if (-not $p.WaitForExit($Seconds * 1000)) { try { $p.Kill() } catch { }; return }
        $p.WaitForExit()
        [pscustomobject]@{ ExitCode = $p.ExitCode; Output = $stdout.Result }
    } catch { }
}

# --- collecting (only on the server itself) ---

function Get-ADData {
    $d = [ordered]@{ repadmin = $null; pdc = ""; isPdc = $false; w32tm = $null; shares = @(); sysvolReady = 0 }
    # replication with all partners of this domain controller, as CSV (the columns are not translated)
    $r = Invoke-Tool (Join-Path $env:SystemRoot "System32\repadmin.exe") "/showrepl localhost /csv" 45
    # its exit code is not used: with failing partners repadmin may end with an error and still print the CSV, which
    # holds exactly those failures
    if ($r -and "$($r.Output)".Contains("showrepl_")) { $d.repadmin = $r.Output }
    # the PDC emulator of the domain (.NET, no AD module needed) and this server's time offset to it
    $d.pdc = [string](@(Invoke-Limited { [DirectoryServices.ActiveDirectory.Domain]::GetComputerDomain().PdcRoleOwner.Name } 15) | Select-Object -First 1)
    if ($d.pdc) {
        $d.isPdc = $d.pdc.Split(".")[0] -eq $env:COMPUTERNAME
        if (-not $d.isPdc -and $d.pdc -match '^[A-Za-z0-9.-]+$') {
            $t = Invoke-Tool (Join-Path $env:SystemRoot "System32\w32tm.exe") "/stripchart /computer:$($d.pdc) /samples:1 /dataonly" 20
            if ($t) { $d.w32tm = $t.Output }
        }
    }
    # SYSVOL and NETLOGON shared (the domain controller serves group policies and logon scripts)
    $d.shares = @(Invoke-Limited { Get-CimInstance -ClassName Win32_Share -Filter "Name='SYSVOL' OR Name='NETLOGON'" -ErrorAction Stop | ForEach-Object { [string]$_.Name } } 15)
    $d.sysvolReady = [int](Get-ItemProperty -ErrorAction SilentlyContinue "HKLM:\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters").SysvolReady
    $d
}

function Get-DNSData {
    # forward primary and secondary zones of this DNS server (CIM provider of the role), at most 20, each asked for
    # its SOA record on this server
    $items = @(Invoke-Limited {
        $names = @(Get-CimInstance -Namespace root/MicrosoftDNS -ClassName MicrosoftDNS_Zone -ErrorAction Stop |
            Where-Object { -not $_.Reverse -and ($_.ZoneType -eq 1 -or $_.ZoneType -eq 2) -and $_.Name -ne "TrustAnchors" } |
            Sort-Object Name | Select-Object -First 20 | ForEach-Object { [string]$_.Name })
        [pscustomobject]@{ kind = "ok" }
        foreach ($z in $names) {
            $ok = 0
            try { if (Resolve-DnsName -Name $z -Type SOA -Server 127.0.0.1 -DnsOnly -QuickTimeout -ErrorAction Stop) { $ok = 1 } } catch { }
            [pscustomobject]@{ kind = "zone"; name = $z; answers = $ok }
        }
    } 30)
    [ordered]@{ queried = [bool]($items | Where-Object { $_.kind -eq "ok" }); zones = @($items | Where-Object { $_.kind -eq "zone" }) }
}

function Get-DHCPData {
    # IPv4 scopes with their use and the failover relationships (DhcpServer module, installed with the role's tools)
    $items = @(Invoke-Limited {
        Import-Module DhcpServer -ErrorAction Stop
        $scopes = @(Get-DhcpServerv4Scope -ErrorAction Stop)
        [pscustomobject]@{ kind = "ok" }
        $stats = @(Get-DhcpServerv4ScopeStatistics -ErrorAction SilentlyContinue)
        foreach ($s in $scopes) {
            $st = $stats | Where-Object { [string]$_.ScopeId -eq [string]$s.ScopeId } | Select-Object -First 1
            [pscustomobject]@{ kind = "scope"; scope = [string]$s.ScopeId; name = [string]$s.Name; state = [string]$s.State
                inUse = [long]$st.InUse; free = [long]$st.Free; percent = [double]$st.PercentageInUse }
        }
        foreach ($f in @(Get-DhcpServerv4Failover -ErrorAction SilentlyContinue)) {
            [pscustomobject]@{ kind = "failover"; name = [string]$f.Name; partner = [string]$f.PartnerServer; mode = [string]$f.Mode; state = [string]$f.State }
        }
    } 30)
    [ordered]@{ queried = [bool]($items | Where-Object { $_.kind -eq "ok" }); scopes = @($items | Where-Object { $_.kind -eq "scope" }); failover = @($items | Where-Object { $_.kind -eq "failover" }) }
}

function Get-HyperVData {
    # virtual machines with state, heartbeat, replication and their checkpoints (Hyper-V module of the role)
    $items = @(Invoke-Limited {
        Import-Module Hyper-V -ErrorAction Stop
        $all = @(Get-VM -ErrorAction Stop)
        [pscustomobject]@{ kind = "ok" }
        $snaps = @()
        if ($all.Count -gt 0) { $snaps = @(Get-VMSnapshot -VM $all -ErrorAction SilentlyContinue) }
        foreach ($v in $all) {
            # checkpoints made by people or backups; Hyper-V Replica's recovery points are not counted
            $cp = @($snaps | Where-Object { $_.VMId -eq $v.VMId -and [string]$_.SnapshotType -notmatch 'Replica' } |
                ForEach-Object { ([DateTimeOffset]$_.CreationTime).ToUnixTimeSeconds() })
            [pscustomobject]@{ kind = "vm"; name = [string]$v.Name; id = [string]$v.VMId; state = [string]$v.State; heartbeat = [string]$v.Heartbeat
                replicationMode = [string]$v.ReplicationMode; replicationState = [string]$v.ReplicationState; replicationHealth = [string]$v.ReplicationHealth
                checkpoints = $cp }
        }
    } 60)
    [ordered]@{ queried = [bool]($items | Where-Object { $_.kind -eq "ok" }); vms = @($items | Where-Object { $_.kind -eq "vm" }) }
}

# Collects the assigned roles that are installed on this server (each role is identified by its service).
function Get-RoleData([string[]] $Roles) {
    $services = @(Get-Service -ErrorAction SilentlyContinue | ForEach-Object { $_.Name })
    $data = [ordered]@{ now = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds(); roles = @() }
    foreach ($role in $Roles) {
        switch ($role) {
            "adds" { if ($services -contains "NTDS") { $data.roles += $role; $data.ad = Get-ADData } }
            "windns" { if ($services -contains "DNS") { $data.roles += $role; $data.dns = Get-DNSData } }
            "windhcp" { if ($services -contains "DHCPServer") { $data.roles += $role; $data.dhcp = Get-DHCPData } }
            "hyperv" { if ($services -contains "vmms") { $data.roles += $role; $data.hyperv = Get-HyperVData } }
        }
    }
    [pscustomobject]$data
}

# --- formatting (also used by the tests with recorded values) ---

# Turns the collected values into the Prometheus text format: one TYPE line per family, every series once.
function Format-Roles($Data) {
    $metrics = [ordered]@{}
    $seen = @{}
    function Add-Metric([string] $Name, [string] $Labels, $Value) {
        $series = if ($Labels) { "$Name{$Labels}" } else { $Name }
        if ($seen.ContainsKey($series)) { return }
        $seen[$series] = $true
        if (-not $metrics.Contains($Name)) { $metrics[$Name] = New-Object System.Collections.Generic.List[string] }
        $metrics[$Name].Add([string]::Format($inv, '{0} {1}', $series, $Value))
    }
    $roles = @($Data.roles)
    foreach ($role in $roles) { Add-Metric "ironwatch_server_role" ('role="{0}"' -f (Format-Label $role)) 1 }

    if ($roles -contains "adds" -and $Data.ad) {
        $ad = $Data.ad
        $ok = [int]($null -ne $ad.repadmin -and "$($ad.repadmin)".Contains("showrepl_"))
        Add-Metric "ironwatch_ad_replication_query_ok" "" $ok
        Add-Metric "ironwatch_server_role_query_ok" 'role="Active Directory"' $ok
        if ($ad.repadmin) {
            # showrepl_INFO, destination site, destination DC, naming context, source site, source DC, transport,
            # number of failures, last failure time, last success time, last failure status
            $header = "type", "destSite", "dest", "partition", "sourceSite", "source", "transport", "failures", "lastFailure", "lastSuccess", "status"
            $rows = @("$($ad.repadmin)" -split "\r?\n" | Where-Object { $_ -like "showrepl_INFO,*" } | ConvertFrom-Csv -Header $header)
            foreach ($r in $rows) {
                $l = 'partner="{0}",partition="{1}"' -f (Format-Label $r.source), (Format-Label $r.partition)
                $failures = 0; [void][int]::TryParse([string]$r.failures, [ref]$failures)
                $status = 0L; [void][long]::TryParse([string]$r.status, [ref]$status)
                Add-Metric "ironwatch_ad_replication_failures" $l $failures
                Add-Metric "ironwatch_ad_replication_last_result" $l $status
            }
        }
        Add-Metric "ironwatch_ad_is_pdc" "" ([int][bool]$ad.isPdc)
        if ($ad.w32tm) {
            # the last line with a sample: "12:00:00, +00.0123456s" (an error reads "12:00:00, error: 0x800705B4")
            $sample = @("$($ad.w32tm)" -split "\r?\n" | Where-Object { $_ -match ',\s*[+-]?\d+[.,]\d+s\s*$' }) | Select-Object -Last 1
            if ($sample -and $sample -match ',\s*([+-]?\d+)[.,](\d+)s\s*$') {
                Add-Metric "ironwatch_ad_pdc_offset_seconds" ('pdc="{0}"' -f (Format-Label $ad.pdc)) ([double]::Parse("$($Matches[1]).$($Matches[2])", $inv))
            }
        }
        $shares = @($ad.shares | ForEach-Object { ([string]$_).ToUpperInvariant() })
        Add-Metric "ironwatch_ad_sysvol_shared" "" ([int](($shares -contains "SYSVOL") -and ($shares -contains "NETLOGON") -and [int]$ad.sysvolReady -eq 1))
    }

    if ($roles -contains "windns" -and $Data.dns) {
        Add-Metric "ironwatch_dns_query_ok" "" ([int][bool]$Data.dns.queried)
        Add-Metric "ironwatch_server_role_query_ok" 'role="DNS server"' ([int][bool]$Data.dns.queried)
        foreach ($z in @($Data.dns.zones)) {
            if ($z.name) { Add-Metric "ironwatch_dns_zone_answers" ('zone="{0}"' -f (Format-Label $z.name)) ([int]$z.answers) }
        }
    }

    if ($roles -contains "windhcp" -and $Data.dhcp) {
        Add-Metric "ironwatch_dhcp_query_ok" "" ([int][bool]$Data.dhcp.queried)
        Add-Metric "ironwatch_server_role_query_ok" 'role="DHCP server"' ([int][bool]$Data.dhcp.queried)
        foreach ($s in @($Data.dhcp.scopes)) {
            if (-not $s.scope) { continue }
            $l = 'scope="{0}"' -f (Format-Label $s.scope)
            $active = [int]([string]$s.state -eq "Active")
            Add-Metric "ironwatch_dhcp_scope_info" ('{0},name="{1}",state="{2}"' -f $l, (Format-Label $s.name), (Format-Label $s.state).ToLowerInvariant()) 1
            Add-Metric "ironwatch_dhcp_scope_active" $l $active
            Add-Metric "ironwatch_dhcp_scope_addresses_in_use" $l ([long]$s.inUse)
            Add-Metric "ironwatch_dhcp_scope_addresses_free" $l ([long]$s.free)
            # the use only of active scopes (an inactive scope hands out no addresses)
            if ($active) { Add-Metric "ironwatch_dhcp_scope_in_use_percent" $l ([math]::Round([double]$s.percent, 1)) }
        }
        foreach ($f in @($Data.dhcp.failover)) {
            if (-not $f.name) { continue }
            $l = 'relationship="{0}"' -f (Format-Label $f.name)
            Add-Metric "ironwatch_dhcp_failover_info" ('{0},partner="{1}",mode="{2}",state="{3}"' -f $l, (Format-Label $f.partner), (Format-Label $f.mode).ToLowerInvariant(), (Format-Label $f.state).ToLowerInvariant()) 1
            Add-Metric "ironwatch_dhcp_failover_normal" $l ([int]([string]$f.state -eq "Normal"))
        }
    }

    if ($roles -contains "hyperv" -and $Data.hyperv) {
        Add-Metric "ironwatch_hyperv_query_ok" "" ([int][bool]$Data.hyperv.queried)
        Add-Metric "ironwatch_server_role_query_ok" 'role="Hyper-V"' ([int][bool]$Data.hyperv.queried)
        $vms = @($Data.hyperv.vms | Where-Object { $_.name })
        # VMs may share a name: those get the start of their ID, so that every series stays unique
        $dup = @($vms | Group-Object name | Where-Object { $_.Count -gt 1 } | ForEach-Object { $_.Name })
        $states = [ordered]@{}
        foreach ($v in $vms) {
            $name = Format-Label $v.name
            if ($dup -contains $v.name) { $name = "$name ($(([string]$v.id).Substring(0, [math]::Min(8, ([string]$v.id).Length))))" }
            $l = 'vm="{0}"' -f $name
            $state = (Format-Label $v.state).ToLowerInvariant()
            $states[$state] = 1 + [int]$states[$state]
            Add-Metric "ironwatch_hyperv_vm_info" ('{0},state="{1}"' -f $l, $state) 1
            Add-Metric "ironwatch_hyperv_vm_running" $l ([int]($state -eq "running"))
            # heartbeat of running VMs: OK*, or lost after it was there (LostCommunication, Error); no contact at all
            # (no integration services, still booting) and switched off are not rated
            $hb = [string]$v.heartbeat
            if ($state -eq "running" -and $hb -match '^(Ok|LostCommunication|Error)') { Add-Metric "ironwatch_hyperv_vm_heartbeat_ok" $l ([int]($hb -like "Ok*")) }
            if ([string]$v.replicationMode -and [string]$v.replicationMode -ne "None") {
                $health = [string]$v.replicationHealth
                Add-Metric "ironwatch_hyperv_replication_info" ('{0},mode="{1}",state="{2}",health="{3}"' -f $l, (Format-Label $v.replicationMode).ToLowerInvariant(), (Format-Label $v.replicationState).ToLowerInvariant(), (Format-Label $health).ToLowerInvariant()) 1
                Add-Metric "ironwatch_hyperv_replication_critical" $l ([int]($health -eq "Critical"))
                Add-Metric "ironwatch_hyperv_replication_warning" $l ([int]($health -eq "Warning"))
            }
            $cp = @($v.checkpoints | Where-Object { $null -ne $_ } | ForEach-Object { [long]$_ })
            Add-Metric "ironwatch_hyperv_checkpoints" $l $cp.Count
            if ($cp.Count -gt 0) {
                $oldest = ($cp | Measure-Object -Minimum).Minimum
                Add-Metric "ironwatch_hyperv_checkpoint_oldest_age_days" $l ([math]::Round(([long]$Data.now - $oldest) / 86400, 1))
            }
        }
        foreach ($s in $states.Keys) { Add-Metric "ironwatch_hyperv_vms" ('state="{0}"' -f $s) $states[$s] }
    }

    Add-Metric "ironwatch_server_roles_last_run_timestamp_seconds" "" ([long]$Data.now)
    $text = New-Object Text.StringBuilder
    foreach ($name in $metrics.Keys) {
        [void]$text.Append("# TYPE $name gauge`n")
        foreach ($line in $metrics[$name]) { [void]$text.Append($line + "`n") }
    }
    $text.ToString()
}

if ($Fixture) {
    # UTF-8 on stdout, whatever the console's code page
    $bytes = (New-Object Text.UTF8Encoding($false)).GetBytes((Format-Roles ([IO.File]::ReadAllText($Fixture) | ConvertFrom-Json)))
    $stdout = [Console]::OpenStandardOutput()
    $stdout.Write($bytes, 0, $bytes.Length)
    $stdout.Flush()
    exit 0
}
$dir = Join-Path $env:ProgramData "Ironwatch"
$outDir = Join-Path $dir "roles"
$out = Join-Path $outDir "server-roles.prom"
$module = Join-Path $dir "module.alloy"
# the roles assigned to this server (nothing to do while there are none)
$roles = @()
if (Test-Path $module) {
    $m = [regex]::Match([IO.File]::ReadAllText($module), '// ironwatch-roles: ([a-z ]+)')
    if ($m.Success) { $roles = @($m.Groups[1].Value.Split(" ", [StringSplitOptions]::RemoveEmptyEntries)) }
}
if ($roles.Count -eq 0) {
    Remove-Item -Force -ErrorAction SilentlyContinue $out
    exit 0
}
New-Item -ItemType Directory -Force $outDir | Out-Null
$text = Format-Roles (Get-RoleData $roles)
$tmp = "$out.new"
[IO.File]::WriteAllText($tmp, $text, (New-Object Text.UTF8Encoding($false)))
Move-Item -Force $tmp $out
# a query that hangs inside Windows (its runspace cannot be stopped) must not keep this process alive until the task's
# time limit, which would skip the next runs
[Environment]::Exit(0)
'@
$serverRolesPath = Join-Path $dir "server-roles.ps1"
[IO.File]::WriteAllText($serverRolesPath, $serverRoles, $utf8)
$rolesAction = New-ScheduledTaskAction -Execute "powershell.exe" -Argument "-NoProfile -NonInteractive -WindowStyle Hidden -ExecutionPolicy Bypass -File `"$serverRolesPath`""
$rolesTriggers = @((New-ScheduledTaskTrigger -AtStartup), (New-ScheduledTaskTrigger -Once -At (Get-Date) -RepetitionInterval (New-TimeSpan -Minutes 5)))
$rolesSettings = New-ScheduledTaskSettingsSet -ExecutionTimeLimit (New-TimeSpan -Minutes 4) -MultipleInstances IgnoreNew -StartWhenAvailable
Register-ScheduledTask -TaskName "Ironwatch server roles" -Action $rolesAction -Trigger $rolesTriggers -Settings $rolesSettings -User "SYSTEM" -RunLevel Highest -Force | Out-Null
$action = New-ScheduledTaskAction -Execute "powershell.exe" -Argument "-NoProfile -NonInteractive -WindowStyle Hidden -ExecutionPolicy Bypass -File `"$updaterPath`""
$triggers = @((New-ScheduledTaskTrigger -AtStartup), (New-ScheduledTaskTrigger -Once -At (Get-Date) -RepetitionInterval (New-TimeSpan -Minutes 1)))
$settings = New-ScheduledTaskSettingsSet -ExecutionTimeLimit (New-TimeSpan -Minutes 2) -MultipleInstances IgnoreNew -StartWhenAvailable
Register-ScheduledTask -TaskName "Ironwatch agent configuration" -Action $action -Trigger $triggers -Settings $settings -User "SYSTEM" -RunLevel Highest -Force | Out-Null
$config = @"
// Ironwatch agent - the configuration is managed centrally in the Ironwatch web UI and fetched by the scheduled
// task "Ironwatch agent configuration"; Alloy loads the last fetched version, also while Ironwatch is unreachable.
import.file "ironwatch" {
  filename       = "C:/ProgramData/Ironwatch/module.alloy"
  detector       = "poll"
  poll_frequency = "15s"
}

ironwatch.agent "main" { }
"@
$configPath = Join-Path $dir "config.alloy"
[IO.File]::WriteAllText($configPath, $config, $utf8)

# --- Grafana Alloy ---
Write-Host "==> Installing Grafana Alloy $AlloyVersion"
$zip = Join-Path $work "alloy-installer.zip"
Invoke-WebRequest -UseBasicParsing -OutFile $zip "https://github.com/grafana/alloy/releases/download/v$AlloyVersion/alloy-installer-windows-amd64.exe.zip"
Assert-Installer $zip $AlloyZipSha256 ""
Expand-Archive -Force $zip $work
$alloyExe = Join-Path $work "alloy-installer-windows-amd64.exe"
Assert-Installer $alloyExe $AlloyExeSha256 "O=Grafana Labs"
$p = Start-Process -FilePath $alloyExe -ArgumentList "/S", "/CONFIG=`"$configPath`"" -Wait -PassThru
if ($p.ExitCode -ne 0) { throw "Alloy installer failed with exit code $($p.ExitCode)" }
# restart after crashes
sc.exe failure Alloy reset= 86400 actions= restart/30000/restart/30000/restart/60000 | Out-Null
Restart-Service -Name "Alloy"
Write-Host "==> Alloy is running; its configuration comes from $Url (checked every minute)"

# --- Wazuh agent (optional) ---
if ($InstallWazuh -and $WazuhManager) {
    Write-Host "==> Installing Wazuh agent $WazuhVersion (manager: $WazuhManager, group: $WazuhGroup)"
    $msi = Join-Path $work "wazuh-agent.msi"
    Invoke-WebRequest -UseBasicParsing -OutFile $msi "https://packages.wazuh.com/4.x/windows/wazuh-agent-$WazuhVersion-1.msi"
    Assert-Installer $msi $WazuhMsiSha256 'O="Wazuh, Inc"'
    $p = Start-Process msiexec.exe -Wait -PassThru -ArgumentList @("/i", "`"$msi`"", "/q", "WAZUH_MANAGER=$WazuhManager",
        "WAZUH_REGISTRATION_PASSWORD=$WazuhPassword", "WAZUH_AGENT_GROUP=$WazuhGroup")
    if ($p.ExitCode -ne 0) { throw "Wazuh agent installer failed with exit code $($p.ExitCode)" }
    Start-Service -Name "WazuhSvc"
}

Remove-Item -Recurse -Force $work
Write-Host "==> Done. The system appears in Ironwatch within about a minute."

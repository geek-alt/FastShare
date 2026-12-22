# Read-only Windows PowerShell 5.1 helper for direct operator selection.
# Queries saved Wi-Fi Direct AssociationEndpoint (AEP) records with WinRT
# FindAllAsync and independently re-reads each exact ID with CreateFromIdAsync.
# It never pairs, connects, discovers, enables a radio or changes anything.
# Only the IsPaired property, Id and Kind are read; names are never requested or
# used. Output goes only to the capturing trusted controller in memory. It writes
# no files and emits no console logs; operators see per-run opaque labels only.
[CmdletBinding()]
param([int]$TimeoutMs = 20000)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$WarningPreference = 'SilentlyContinue'

function Write-Result([object]$Value) {
    [Console]::Out.Write(($Value | ConvertTo-Json -Depth 6 -Compress))
}

if ($TimeoutMs -lt 500) { $TimeoutMs = 500 }
if ($TimeoutMs -gt 30000) { $TimeoutMs = 30000 }

try {
    Add-Type -AssemblyName System.Runtime.WindowsRuntime
    $di = [Windows.Devices.Enumeration.DeviceInformation,Windows.Devices.Enumeration,ContentType=WindowsRuntime]
    $kind = [Windows.Devices.Enumeration.DeviceInformationKind,Windows.Devices.Enumeration,ContentType=WindowsRuntime]
    $coll = [Windows.Devices.Enumeration.DeviceInformationCollection,Windows.Devices.Enumeration,ContentType=WindowsRuntime]
    $asTask = [System.WindowsRuntimeSystemExtensions].GetMethods() | Where-Object {
        $_.Name -eq 'AsTask' -and $_.IsGenericMethod -and $_.GetParameters().Length -eq 1 -and
        $_.GetParameters()[0].ParameterType.Name -eq 'IAsyncOperation`1'
    } | Select-Object -First 1
    if ($null -eq $asTask) {
        Write-Result ([ordered]@{ ok = $false; reason = 'winrt_unavailable' })
        exit 0
    }

    # Wi-Fi Direct protocol GUID. Saved paired records only; no IsPresent or
    # enabled-interface requirement.
    $query = 'System.Devices.Aep.ProtocolId:="{0407d24e-53de-4c9a-9ba1-9ced54641188}" AND System.Devices.Aep.IsPaired:=System.StructuredQueryType.Boolean#True'
    $properties = [string[]]@('System.Devices.Aep.IsPaired')
    # Canonical saved ID: exact prefix, six colon-separated uppercase hex octets.
    $pattern = '^WiFiDirect#[0-9A-F]{2}(?::[0-9A-F]{2}){5}\z'

    $op = $di::FindAllAsync($query, $properties, $kind::AssociationEndpoint)
    $task = $asTask.MakeGenericMethod($coll).Invoke($null, @($op))
    if (!$task.Wait($TimeoutMs)) {
        try { $op.Cancel() } catch { }
        Write-Result ([ordered]@{ ok = $false; reason = 'paired_query_timeout' })
        exit 0
    }
    $found = $task.Result
    if ($null -eq $found) {
        Write-Result ([ordered]@{ ok = $false; reason = 'paired_query_invalid' })
        exit 0
    }

    $seen = New-Object 'System.Collections.Generic.HashSet[string]'
    $records = New-Object 'System.Collections.Generic.List[object]'
    foreach ($item in $found) {
        if ($null -eq $item -or $null -eq $item.Id -or $null -eq $item.Pairing) {
            Write-Result ([ordered]@{ ok = $false; reason = 'paired_record_invalid' })
            exit 0
        }
        $isPaired = $false
        try { $isPaired = ($item.Pairing.IsPaired -eq $true) } catch { $isPaired = $false }
        if (-not $isPaired) { continue }
        $id = [string]$item.Id
        if ($id -cnotmatch $pattern) {
            Write-Result ([ordered]@{ ok = $false; reason = 'paired_id_noncanonical' })
            exit 0
        }
        $queryKind = $false
        try { $queryKind = ($item.Kind -eq $kind::AssociationEndpoint) } catch { $queryKind = $false }
        if (-not $queryKind) {
            Write-Result ([ordered]@{ ok = $false; reason = 'paired_kind_invalid' })
            exit 0
        }
        if (-not $seen.Add($id)) {
            Write-Result ([ordered]@{ ok = $false; reason = 'paired_record_duplicate' })
            exit 0
        }
        if ($records.Count -ge 64) {
            Write-Result ([ordered]@{ ok = $false; reason = 'paired_record_limit' })
            exit 0
        }

        # Independent lookup by the exact saved ID. A single enumeration is
        # never trusted by itself.
        $recheckId = ''
        $recheckPaired = $false
        $recheckKind = $false
        $lookup = $di::CreateFromIdAsync($id, $properties, $kind::AssociationEndpoint)
        if ($null -ne $lookup) {
            $read = $asTask.MakeGenericMethod($di).Invoke($null, @($lookup))
            if ($read.Wait($TimeoutMs)) {
                $again = $read.Result
                if ($null -ne $again -and $null -ne $again.Id -and $null -ne $again.Pairing) {
                    $recheckId = [string]$again.Id
                    try { $recheckPaired = ($again.Pairing.IsPaired -eq $true) } catch { $recheckPaired = $false }
                    try { $recheckKind = ($again.Kind -eq $kind::AssociationEndpoint) } catch { $recheckKind = $false }
                }
            } else {
                try { $lookup.Cancel() } catch { }
            }
        }
        $records.Add([ordered]@{
            id = $id
            query_paired = $true
            query_kind = [bool]$queryKind
            recheck_id = $recheckId
            recheck_paired = [bool]$recheckPaired
            recheck_kind = [bool]$recheckKind
        })
    }

    Write-Result ([ordered]@{
        ok = $true
        records = @($records.ToArray())
    })
} catch {
    Write-Result ([ordered]@{ ok = $false; reason = 'windows_selection_query_failed' })
}
exit 0

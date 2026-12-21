# Read-only Windows PowerShell 5.1 diagnostic. Queries saved records; no pairing or connection.
[CmdletBinding()]
param([string]$BackendDll)
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Runtime.WindowsRuntime
$di = [Windows.Devices.Enumeration.DeviceInformation,Windows.Devices.Enumeration,ContentType=WindowsRuntime]
$kind = [Windows.Devices.Enumeration.DeviceInformationKind,Windows.Devices.Enumeration,ContentType=WindowsRuntime]
$coll = [Windows.Devices.Enumeration.DeviceInformationCollection,Windows.Devices.Enumeration,ContentType=WindowsRuntime]
$asTask = [System.WindowsRuntimeSystemExtensions].GetMethods() | Where-Object {
    $_.Name -eq 'AsTask' -and $_.IsGenericMethod -and $_.GetParameters().Length -eq 1 -and
    $_.GetParameters()[0].ParameterType.Name -eq 'IAsyncOperation`1'
} | Select-Object -First 1
# Wi-Fi Direct protocol GUID. Do not require IsPresent or an enabled interface.
$query = 'System.Devices.Aep.ProtocolId:="{0407d24e-53de-4c9a-9ba1-9ced54641188}" AND System.Devices.Aep.IsPaired:=System.StructuredQueryType.Boolean#True'
$properties = [string[]]@('System.Devices.Aep.IsPaired')
$op = $di::FindAllAsync($query, $properties, $kind::AssociationEndpoint)
$task = $asTask.MakeGenericMethod($coll).Invoke($null, @($op))
if (!$task.Wait(20000)) { $op.Cancel(); throw 'Saved pairing query timed out; state unknown' }
if ($BackendDll) {
    Add-Type -Path (Resolve-Path $BackendDll).Path
    $backend = New-Object FastShare.WiFiDirect.Windows.WinRTWiFiDirectBackend
}
$confirmed = 0
foreach ($item in $task.Result) {
    if (!$item.Pairing.IsPaired -or !$item.Id.StartsWith('WiFiDirect#',[StringComparison]::OrdinalIgnoreCase)) { continue }
    if ($BackendDll) {
        $cts = New-Object Threading.CancellationTokenSource
        try {
            $cts.CancelAfter(5000)
            $inspection = $backend.InspectPeerAsync($item.Id, $cts.Token).GetAwaiter().GetResult()
            if ($inspection.PairingKnown -and $inspection.IsPaired -and $inspection.DeviceId -ceq $item.Id) { $confirmed++ }
        } finally { $cts.Dispose() }
    } else {
        $lookup = $di::CreateFromIdAsync($item.Id, $properties, $kind::AssociationEndpoint)
        $read = $asTask.MakeGenericMethod($di).Invoke($null, @($lookup))
        if (!$read.Wait(20000)) { $lookup.Cancel(); throw 'Recheck timed out; state unknown' }
        if ($read.Result.Id -ceq $item.Id -and $read.Result.Pairing.IsPaired) { $confirmed++ }
    }
}
[pscustomobject]@{
    SavedRecords = $task.Result.Count
    ExactPairedRecords = $confirmed
    AuthenticatedFastSharePeer = $false
    ConnectionAttempted = $false
}
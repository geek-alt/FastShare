# Persistent read-only Windows paired Wi-Fi Direct AEP probe.
# Pre-warmed once before the trial: performs the complete initial DeviceWatcher
# enumeration, then answers fresh snapshot requests over stdin/stdout in ~1 ms.
# It never pairs, connects, discovers, enables a radio or changes an interface.
# Output contains salted SHA-256 tokens only, never AEP IDs or interface GUIDs.
[CmdletBinding()]
param([int]$StartupTimeoutMs = 12000)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$WarningPreference = 'SilentlyContinue'

function Write-Line([object]$Value) {
    [Console]::Out.WriteLine(($Value | ConvertTo-Json -Depth 6 -Compress))
    [Console]::Out.Flush()
}

$salt = [string]$env:FASTSHARE_RESTORATION_SALT
if ([string]::IsNullOrWhiteSpace($salt) -or $salt -notmatch '^[0-9A-Fa-f]{16,128}$') {
    Write-Line ([ordered]@{ ready = $false; reason = 'salt_invalid' })
    exit 0
}
if ($StartupTimeoutMs -lt 500) { $StartupTimeoutMs = 500 }
if ($StartupTimeoutMs -gt 20000) { $StartupTimeoutMs = 20000 }

$source = @'
using System;
using System.Collections;
using System.Collections.Generic;
using System.Reflection;
using System.Security.Cryptography;
using System.Text;

public static class AepState
{
    private static readonly object Gate = new object();
    private static readonly HashSet<string> Ids = new HashSet<string>();
    private static string Salt = "";

    public static bool Completed;
    public static bool Stopped;
    public static bool Dirty;
    public static string Last = "";

    public static void Init(string salt)
    {
        lock (Gate)
        {
            Salt = salt;
            Ids.Clear();
            Completed = false;
            Stopped = false;
            Dirty = false;
            Last = "";
        }
    }

    private static string IdOf(object args)
    {
        if (args == null) return null;
        PropertyInfo p = args.GetType().GetProperty("Id");
        return p == null ? null : p.GetValue(args, null) as string;
    }

    private static string Token(string id)
    {
        using (SHA256 sha = SHA256.Create())
        {
            byte[] hash = sha.ComputeHash(Encoding.UTF8.GetBytes(Salt + "|pair|" + id));
            StringBuilder sb = new StringBuilder(64);
            for (int i = 0; i < hash.Length; i++) sb.Append(hash[i].ToString("x2"));
            return sb.ToString();
        }
    }

    public static void OnAdded(object sender, object args)
    {
        string id = IdOf(args);
        lock (Gate)
        {
            if (id != null) { Ids.Add(id); Last = "added"; }
        }
    }

    public static void OnRemoved(object sender, object args)
    {
        string id = IdOf(args);
        lock (Gate)
        {
            if (id != null) { Ids.Remove(id); Last = "removed"; }
        }
    }

    public static void OnUpdated(object sender, object args)
    {
        string id = IdOf(args);
        bool known = false;
        bool paired = false;
        if (id != null)
        {
            try
            {
                PropertyInfo pp = args.GetType().GetProperty("Properties");
                object props = pp == null ? null : pp.GetValue(args, null);
                IEnumerable enumerable = props as IEnumerable;
                if (enumerable != null)
                {
                    foreach (object item in enumerable)
                    {
                        if (item == null) continue;
                        Type kt = item.GetType();
                        PropertyInfo kp = kt.GetProperty("Key");
                        PropertyInfo vp = kt.GetProperty("Value");
                        if (kp == null || vp == null) continue;
                        if (!Equals(kp.GetValue(item, null), "System.Devices.Aep.IsPaired")) continue;
                        object value = vp.GetValue(item, null);
                        if (value is bool) { known = true; paired = (bool)value; }
                        break;
                    }
                }
            }
            catch { known = false; }
        }
        lock (Gate)
        {
            if (known)
            {
                if (paired) Ids.Add(id); else Ids.Remove(id);
                Last = "updated_checked";
            }
            else
            {
                Dirty = true;
                Last = "updated_unknown";
            }
        }
    }

    public static void OnCompleted(object sender, object args)
    {
        lock (Gate) { Completed = true; }
    }

    public static void OnStopped(object sender, object args)
    {
        lock (Gate) { Stopped = true; }
    }

    public static bool IsDirty() { lock (Gate) { return Dirty; } }

    public static string[] Tokens()
    {
        lock (Gate)
        {
            List<string> list = new List<string>();
            foreach (string id in Ids) list.Add(Token(id));
            list.Sort(StringComparer.Ordinal);
            return list.ToArray();
        }
    }
}
'@

function Test-WatcherHealthy([object]$Watcher) {
    $status = [string]$Watcher.Status
    return (@('Started', 'EnumerationCompleted') -contains $status) -and
        [AepState]::Completed -and (-not [AepState]::Stopped) -and (-not [AepState]::IsDirty())
}

try {
    Add-Type -TypeDefinition $source
    Add-Type -AssemblyName System.Runtime.WindowsRuntime
    $di = [Windows.Devices.Enumeration.DeviceInformation,Windows.Devices.Enumeration,ContentType=WindowsRuntime]
    $kind = [Windows.Devices.Enumeration.DeviceInformationKind,Windows.Devices.Enumeration,ContentType=WindowsRuntime]
    $dwatcher = [Windows.Devices.Enumeration.DeviceWatcher,Windows.Devices.Enumeration,ContentType=WindowsRuntime]
    $dinfo = [Windows.Devices.Enumeration.DeviceInformation,Windows.Devices.Enumeration,ContentType=WindowsRuntime]
    $dupdate = [Windows.Devices.Enumeration.DeviceInformationUpdate,Windows.Devices.Enumeration,ContentType=WindowsRuntime]
    $teh = [Windows.Foundation.TypedEventHandler`2,Windows.Foundation,ContentType=WindowsRuntime]

    [AepState]::Init($salt)
    $query = 'System.Devices.Aep.ProtocolId:="{0407d24e-53de-4c9a-9ba1-9ced54641188}" AND System.Devices.Aep.IsPaired:=System.StructuredQueryType.Boolean#True'
    $properties = [string[]]@('System.Devices.Aep.IsPaired')
    $watcher = $di::CreateWatcher($query, $properties, $kind::AssociationEndpoint)
    $tAdded = $teh.MakeGenericType($dwatcher, $dinfo)
    $tChanged = $teh.MakeGenericType($dwatcher, $dupdate)
    $tObj = $teh.MakeGenericType($dwatcher, [object])
    $dwatcher.GetMethod('add_Added').Invoke($watcher, @([Delegate]::CreateDelegate($tAdded, [AepState].GetMethod('OnAdded')))) | Out-Null
    $dwatcher.GetMethod('add_Removed').Invoke($watcher, @([Delegate]::CreateDelegate($tChanged, [AepState].GetMethod('OnRemoved')))) | Out-Null
    $dwatcher.GetMethod('add_Updated').Invoke($watcher, @([Delegate]::CreateDelegate($tChanged, [AepState].GetMethod('OnUpdated')))) | Out-Null
    $dwatcher.GetMethod('add_EnumerationCompleted').Invoke($watcher, @([Delegate]::CreateDelegate($tObj, [AepState].GetMethod('OnCompleted')))) | Out-Null
    $dwatcher.GetMethod('add_Stopped').Invoke($watcher, @([Delegate]::CreateDelegate($tObj, [AepState].GetMethod('OnStopped')))) | Out-Null
    $aborted = $dwatcher.GetMethod('add_Aborted')
    if ($null -ne $aborted) {
        $aborted.Invoke($watcher, @([Delegate]::CreateDelegate($tObj, [AepState].GetMethod('OnStopped')))) | Out-Null
    }
    $watcher.Start()
    $deadline = [DateTime]::UtcNow.AddMilliseconds($StartupTimeoutMs)
    while (-not [AepState]::Completed -and -not [AepState]::Stopped -and -not [AepState]::IsDirty() -and [DateTime]::UtcNow -lt $deadline) {
        Start-Sleep -Milliseconds 10
    }
    if (-not (Test-WatcherHealthy $watcher)) {
        $reason = 'paired_watcher_not_ready'
        if ([AepState]::IsDirty()) { $reason = 'paired_watcher_dirty' }
        elseif ([AepState]::Stopped) { $reason = 'paired_watcher_stopped' }
        elseif ([AepState]::Completed) { $reason = 'paired_watcher_status_invalid' }
        Write-Line ([ordered]@{ ready = $false; reason = $reason })
        try { $watcher.Stop() } catch { }
        exit 0
    }
    Write-Line ([ordered]@{ ready = $true })

    while ($true) {
        $line = [Console]::In.ReadLine()
        if ($null -eq $line) { break }
        $line = $line.Trim()
        if ($line -eq 'Q') { break }
        if (-not $line.StartsWith('S ')) { continue }
        $requestId = $line.Substring(2).Trim()
        if ($requestId -notmatch '^[A-Za-z0-9_-]{1,64}$') { continue }
        try {
            if (Test-WatcherHealthy $watcher) {
                Write-Line ([ordered]@{
                    id = $requestId
                    ok = $true
                    paired = @([AepState]::Tokens())
                })
            } elseif ([AepState]::IsDirty()) {
                Write-Line ([ordered]@{ id = $requestId; ok = $false; reason = 'paired_watcher_dirty' })
            } elseif ([AepState]::Stopped) {
                Write-Line ([ordered]@{ id = $requestId; ok = $false; reason = 'paired_watcher_stopped' })
            } else {
                Write-Line ([ordered]@{ id = $requestId; ok = $false; reason = 'paired_watcher_not_ready' })
            }
        } catch {
            Write-Line ([ordered]@{ id = $requestId; ok = $false; reason = 'paired_watcher_error' })
        }
    }
    try { $watcher.Stop() } catch { }
} catch {
    Write-Line ([ordered]@{ ready = $false; reason = 'paired_watcher_failed' })
    try { if ($null -ne $watcher) { $watcher.Stop() } } catch { }
}
exit 0

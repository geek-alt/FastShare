#requires -Version 5.1
[CmdletBinding()]
param()

# Metadata-only WinRT API type check for Windows PowerShell 5.1.
# This script calls Type.GetType and reflection APIs only. It never constructs
# a WinRT object, never calls a static WinRT factory, never opens a device and
# never invokes a radio, network, pairing or advertising API.

$ErrorActionPreference = 'Stop'
if ([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT) { throw 'windows_only' }

$script:CheckCount = 0
function Get-WinRtType {
    param([string]$FullName, [string]$AssemblyName)
    $type = [Type]::GetType("$FullName, $AssemblyName, ContentType=WindowsRuntime")
    if ($null -eq $type) { throw "Missing WinRT type: $FullName ($AssemblyName)" }
    return $type
}

function Assert-Property {
    param($Type, [string]$Name)
    $property = $Type.GetProperty($Name, [System.Reflection.BindingFlags]'Public,Instance,Static')
    if ($null -eq $property) { throw "Missing property $($Type.FullName).$Name" }
    $script:CheckCount++
}

function Assert-Method {
    param($Type, [string]$Name, [switch]$Static)
    $methods = @($Type.GetMethods([System.Reflection.BindingFlags]'Public,Instance,Static') | Where-Object { $_.Name -eq $Name -and $_.IsStatic -eq [bool]$Static })
    if ($methods.Count -eq 0) { throw "Missing method $($Type.FullName).$Name (static=$([bool]$Static))" }
    $script:CheckCount++
}

function Assert-Event {
    param($Type, [string]$Name)
    $event = $Type.GetEvent($Name, [System.Reflection.BindingFlags]'Public,Instance,Static')
    if ($null -eq $event) { throw "Missing event $($Type.FullName).$Name" }
    $script:CheckCount++
}

function Assert-EnumValue {
    param($Type, [string]$Name)
    if (-not [Enum]::IsDefined($Type, $Name)) { throw "Missing enum value $($Type.FullName).$Name" }
    $script:CheckCount++
}

$wfd = 'Windows.Devices.WiFiDirect'
$enum = 'Windows.Devices.Enumeration'
$net = 'Windows.Networking'

$device = Get-WinRtType 'Windows.Devices.WiFiDirect.WiFiDirectDevice' $wfd
Assert-Method $device 'FromIdAsync' -Static
Assert-Method $device 'GetConnectionEndpointPairs'
Assert-Method $device 'Dispose'
Assert-Property $device 'ConnectionStatus'
Assert-Property $device 'DeviceId'
Assert-Event $device 'ConnectionStatusChanged'

$parameters = Get-WinRtType 'Windows.Devices.WiFiDirect.WiFiDirectConnectionParameters' $wfd
Assert-Property $parameters 'GroupOwnerIntent'
Assert-Property $parameters 'PreferenceOrderedConfigurationMethods'
Assert-Method $parameters 'GetDevicePairingKinds' -Static

$configurationMethod = Get-WinRtType 'Windows.Devices.WiFiDirect.WiFiDirectConfigurationMethod' $wfd
Assert-EnumValue $configurationMethod 'PushButton'
Assert-EnumValue $configurationMethod 'DisplayPin'
Assert-EnumValue $configurationMethod 'ProvidePin'

$publisher = Get-WinRtType 'Windows.Devices.WiFiDirect.WiFiDirectAdvertisementPublisher' $wfd
Assert-Method $publisher 'Start'
Assert-Method $publisher 'Stop'
Assert-Property $publisher 'Advertisement'
Assert-Property $publisher 'Status'
Assert-Event $publisher 'StatusChanged'

$advertisement = Get-WinRtType 'Windows.Devices.WiFiDirect.WiFiDirectAdvertisement' $wfd
Assert-Property $advertisement 'IsAutonomousGroupOwnerEnabled'
Assert-Property $advertisement 'LegacySettings'
Assert-Property $advertisement 'ListenStateDiscoverability'
Assert-Property $advertisement 'SupportedConfigurationMethods'

$legacy = Get-WinRtType 'Windows.Devices.WiFiDirect.WiFiDirectLegacySettings' $wfd
Assert-Property $legacy 'IsEnabled'

$listener = Get-WinRtType 'Windows.Devices.WiFiDirect.WiFiDirectConnectionListener' $wfd
Assert-Event $listener 'ConnectionRequested'

$request = Get-WinRtType 'Windows.Devices.WiFiDirect.WiFiDirectConnectionRequest' $wfd
Assert-Property $request 'DeviceInformation'
Assert-Method $request 'Dispose'

$publisherStatus = Get-WinRtType 'Windows.Devices.WiFiDirect.WiFiDirectAdvertisementPublisherStatus' $wfd
Assert-EnumValue $publisherStatus 'Created'
Assert-EnumValue $publisherStatus 'Started'
Assert-EnumValue $publisherStatus 'Stopped'
Assert-EnumValue $publisherStatus 'Aborted'

$connectionStatus = Get-WinRtType 'Windows.Devices.WiFiDirect.WiFiDirectConnectionStatus' $wfd
Assert-EnumValue $connectionStatus 'Disconnected'
Assert-EnumValue $connectionStatus 'Connected'

$discoverability = Get-WinRtType 'Windows.Devices.WiFiDirect.WiFiDirectAdvertisementListenStateDiscoverability' $wfd
Assert-EnumValue $discoverability 'Normal'

$deviceInfo = Get-WinRtType 'Windows.Devices.Enumeration.DeviceInformation' $enum
Assert-Method $deviceInfo 'CreateFromIdAsync' -Static
Assert-Method $deviceInfo 'FindAllAsync' -Static
Assert-Property $deviceInfo 'Id'
Assert-Property $deviceInfo 'Pairing'
Assert-Property $deviceInfo 'Properties'

$pairing = Get-WinRtType 'Windows.Devices.Enumeration.DeviceInformationPairing' $enum
Assert-Property $pairing 'IsPaired'
Assert-Property $pairing 'CanPair'
Assert-Property $pairing 'Custom'
Assert-Property $pairing 'ProtectionLevel'
# Pairing metadata names only: these methods are never invoked by this script.
Assert-Method $pairing 'PairAsync'
Assert-Method $pairing 'UnpairAsync'

$customPairing = Get-WinRtType 'Windows.Devices.Enumeration.DeviceInformationCustomPairing' $enum
Assert-Method $customPairing 'PairAsync'
Assert-Event $customPairing 'PairingRequested'

$kind = Get-WinRtType 'Windows.Devices.Enumeration.DeviceInformationKind' $enum
Assert-EnumValue $kind 'Device'

$endpoint = Get-WinRtType 'Windows.Networking.EndpointPair' $net
Assert-Property $endpoint 'LocalHostName'
Assert-Property $endpoint 'RemoteHostName'
Assert-Property $endpoint 'LocalServiceName'
Assert-Property $endpoint 'RemoteServiceName'

$hostName = Get-WinRtType 'Windows.Networking.HostName' $net
Assert-Property $hostName 'CanonicalName'
Assert-Property $hostName 'RawName'

Write-Output "PASS WinRT metadata check: $script:CheckCount required members resolved; no WinRT object was constructed and no API was invoked."

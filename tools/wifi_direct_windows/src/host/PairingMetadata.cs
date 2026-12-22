using System;
using System.Collections.Generic;
using System.Reflection;

namespace FastShare.WiFiDirect.Windows.Host
{
    /// <summary>
    /// Metadata-only WinRT pairing API probe. It resolves projected types and
    /// reflection members by name. It never constructs a WinRT object, never
    /// enumerates devices, never calls PairAsync/UnpairAsync, never displays UI and
    /// never changes a pairing.
    /// </summary>
    public static class WinRtPairingApiMetadata
    {
        public const string OperatorFlow = "operator_pairs_out_of_band_host_never_pairs";

        public static PairingApiMetadata ProbeMetadataOnly()
        {
            bool available = true;
            string[] methods = ProbeMethods();

            Type deviceInformation = WinRtType("Windows.Devices.Enumeration.DeviceInformation", "Windows.Devices.Enumeration");
            available &= HasProperty(deviceInformation, "Pairing");
            available &= HasMethod(deviceInformation, "CreateFromIdAsync", true);

            Type pairing = WinRtType("Windows.Devices.Enumeration.DeviceInformationPairing", "Windows.Devices.Enumeration");
            available &= HasProperty(pairing, "IsPaired");
            available &= HasProperty(pairing, "Custom");
            // Presence in metadata only. These delegates are never invoked.
            available &= HasMethod(pairing, "PairAsync", false);
            available &= HasMethod(pairing, "UnpairAsync", false);

            Type custom = WinRtType("Windows.Devices.Enumeration.DeviceInformationCustomPairing", "Windows.Devices.Enumeration");
            available &= HasMethod(custom, "PairAsync", false);

            Type connectionParameters = WinRtType("Windows.Devices.WiFiDirect.WiFiDirectConnectionParameters", "Windows.Devices.WiFiDirect");
            available &= HasProperty(connectionParameters, "PreferenceOrderedConfigurationMethods");
            available &= HasMethod(connectionParameters, "GetDevicePairingKinds", true);

            Type configurationMethod = WinRtType("Windows.Devices.WiFiDirect.WiFiDirectConfigurationMethod", "Windows.Devices.WiFiDirect");
            available &= configurationMethod != null;

            Type advertisement = WinRtType("Windows.Devices.WiFiDirect.WiFiDirectAdvertisement", "Windows.Devices.WiFiDirect");
            available &= HasProperty(advertisement, "SupportedConfigurationMethods");

            return new PairingApiMetadata
            {
                Available = available,
                MethodsSupportedByApi = methods,
                MetadataOnly = true,
                EnumerationPerformed = false,
                PairingPerformed = false,
                OperatorFlow = OperatorFlow
            };
        }

        private static string[] ProbeMethods()
        {
            Type enumType = WinRtType("Windows.Devices.WiFiDirect.WiFiDirectConfigurationMethod", "Windows.Devices.WiFiDirect");
            List<string> methods = new List<string>();
            if (enumType != null)
            {
                if (Enum.IsDefined(enumType, "PushButton")) methods.Add("push_button");
                if (Enum.IsDefined(enumType, "DisplayPin")) methods.Add("display_pin");
                if (Enum.IsDefined(enumType, "ProvidePin")) methods.Add("provide_pin");
            }
            return methods.ToArray();
        }

        private static Type WinRtType(string fullName, string assemblyName)
        {
            try
            {
                return Type.GetType(fullName + ", " + assemblyName + ", ContentType=WindowsRuntime");
            }
            catch
            {
                return null;
            }
        }

        private static bool HasProperty(Type type, string name)
        {
            if (type == null) return false;
            try { return type.GetProperty(name, BindingFlags.Public | BindingFlags.Instance | BindingFlags.Static) != null; }
            catch { return false; }
        }

        private static bool HasMethod(Type type, string name, bool isStatic)
        {
            if (type == null) return false;
            try
            {
                MethodInfo[] methods = type.GetMethods(BindingFlags.Public | BindingFlags.Instance | BindingFlags.Static);
                for (int i = 0; i < methods.Length; i++)
                {
                    if (methods[i].Name == name && methods[i].IsStatic == isStatic) return true;
                }
                return false;
            }
            catch
            {
                return false;
            }
        }
    }
}

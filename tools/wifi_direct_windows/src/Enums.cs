using System;

namespace FastShare.WiFiDirect.Windows
{
    /// <summary>Diagnostic role on the Windows endpoint. There is no combined or default role.</summary>
    public enum DiagnosticRole
    {
        /// <summary>B1: selected Android device is group owner; Windows is the client.</summary>
        AndroidGoWindowsClient = 1,

        /// <summary>B2: Windows is the autonomous group owner; Android is the client.</summary>
        WindowsGoAndroidClient = 2
    }

    public enum SessionState
    {
        Created = 0,
        Starting = 1,
        Advertising = 2,
        Connected = 3,
        Stopping = 4,
        Stopped = 5
    }

    public enum DeviceConnectionStatus
    {
        Disconnected = 0,
        Connected = 1,
        Unknown = 2
    }

    public enum GroupOwnerAdvertisingStatus
    {
        Created = 0,
        Started = 1,
        Stopped = 2,
        Aborted = 3,
        Unknown = 4
    }

    public enum GroupOwnerNotice
    {
        AdvertisingStopped = 1,
        AdvertisingAborted = 2,
        UnexpectedConnectionRequest = 3,
        AmbiguousConnectionRequests = 4
    }

    public static class DiagnosticRoleExtensions
    {
        public static bool IsDefined(this DiagnosticRole role)
        {
            return role == DiagnosticRole.AndroidGoWindowsClient || role == DiagnosticRole.WindowsGoAndroidClient;
        }

        public static string Code(this DiagnosticRole role)
        {
            switch (role)
            {
                case DiagnosticRole.AndroidGoWindowsClient: return "B1";
                case DiagnosticRole.WindowsGoAndroidClient: return "B2";
                default: return "UNKNOWN";
            }
        }

        public static string Name(this DiagnosticRole role)
        {
            switch (role)
            {
                case DiagnosticRole.AndroidGoWindowsClient: return "android_go_windows_client";
                case DiagnosticRole.WindowsGoAndroidClient: return "windows_autonomous_go_android_client";
                default: return "unknown";
            }
        }

        public static int RequestedGroupOwnerIntent(this DiagnosticRole role)
        {
            switch (role)
            {
                case DiagnosticRole.AndroidGoWindowsClient: return 0;
                case DiagnosticRole.WindowsGoAndroidClient: return 15;
                default: throw new ArgumentOutOfRangeException("role", "role_invalid");
            }
        }
    }
}

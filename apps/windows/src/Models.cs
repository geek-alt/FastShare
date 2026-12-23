using System;

namespace FastShare.Windows
{
    public enum OperationKind
    {
        Send,
        Receive
    }

    public enum TransportKind
    {
        Wifi = 0,
        Usb = 1,
        /// <summary>First-class Wi-Fi Direct: the phone hosts the P2P group; this PC joins as client on port 45000.</summary>
        Direct = 2
    }

    public enum StatusKind
    {
        Idle,
        Working,
        Success,
        Warning,
        Error
    }

    public sealed class TransferRequest
    {
        public OperationKind Kind { get; set; }
        public TransportKind Transport { get; set; }
        public string LocalIp { get; set; }
        public string PeerIp { get; set; }
        public int Port { get; set; }
        /// <summary>USB only: the phone-side TCP port used by adb forward/reverse.</summary>
        public int PhonePort { get; set; }
        /// <summary>Receive over Wi-Fi LAN only: advertise this listener to nearby phones for discovery (--advertise).</summary>
        public bool Advertise { get; set; }
        /// <summary>Explicit Offline Wi-Fi mode (phone hotspot, no router). Wi-Fi only; never used for USB or normal LAN.</summary>
        public bool Offline { get; set; }
        /// <summary>Offline Wi-Fi subnet prefix length (1..32) sent as --offline-prefix; zero outside offline mode.</summary>
        public int OfflinePrefix { get; set; }
        internal bool DirectStream { get; set; }
        /// <summary>Advanced-only legacy two-file reuse (--direct-reuse) over one Direct session. Never used by the simple Direct flow.</summary>
        public bool DirectReuse { get; set; }
        /// <summary>Direct receive: require the connected sender to be exactly PeerIp (--require-peer-ip).</summary>
        public bool RequirePeerIp { get; set; }
        public string PeerPin { get; set; }
        public string FilePath { get; set; }
        public string[] TrustedPins { get; set; }
        public bool SendFolder { get; set; }
        public string[] ExtraFiles { get; set; }
        public string SelectionLabel => SendFolder ? "Folder and contents" :
            ExtraFiles != null ? (ExtraFiles.Length + 1) + " files" : "File to send";
        public string SelectionPaths => ExtraFiles == null ? FilePath :
            FilePath + Environment.NewLine + string.Join(Environment.NewLine, ExtraFiles);
        public string DestinationDirectory { get; set; }

        public TransferRequest Clone()
        {
            return new TransferRequest
            {
                Kind = Kind,
                Transport = Transport,
                LocalIp = LocalIp,
                PeerIp = PeerIp,
                Port = Port,
                PhonePort = PhonePort,
                Advertise = Advertise,
                Offline = Offline,
                OfflinePrefix = OfflinePrefix,
                DirectStream = DirectStream,
                DirectReuse = DirectReuse,
                RequirePeerIp = RequirePeerIp,
                PeerPin = PeerPin,
                FilePath = FilePath,
                TrustedPins = TrustedPins == null ? null : (string[])TrustedPins.Clone(),
                SendFolder = SendFolder,
                ExtraFiles = ExtraFiles == null ? null : (string[])ExtraFiles.Clone(),
                DestinationDirectory = DestinationDirectory
            };
        }
    }

    public sealed class FtxCommand
    {
        public FtxCommand(string fileName, string[] arguments)
            : this(fileName, arguments, false)
        {
        }

        public FtxCommand(string fileName, string[] arguments, bool requestProgress)
        {
            if (string.IsNullOrEmpty(fileName)) throw new ArgumentException("A file name is required.", "fileName");
            if (arguments == null) throw new ArgumentNullException("arguments");
            FileName = fileName;
            Arguments = arguments;
            RequestProgress = requestProgress;
        }

        public string FileName { get; private set; }

        public string[] Arguments { get; private set; }

        /// <summary>
        /// When true, the child receives FASTSHARE_PROGRESS=1 so the engine emits
        /// FTX_AUTHENTICATED, FTX_PREPARING and FTX_PROGRESS lines. Other children never receive it.
        /// </summary>
        public bool RequestProgress { get; private set; }

        public string ToCommandLine()
        {
            return WindowsArgumentEscaper.Join(Arguments);
        }
    }

    public enum EngineEventKind
    {
        Listening,
        PeerAccepted,
        BindingLocal,
        Connected,
        Authenticated,
        Reused,
        Preparing,
        WaitingForReceiver,
        Offer,
        Progress,
        TransferComplete,
        FileSaved,
        FileSkipped
    }

    public sealed class EngineEvent
    {
        public EngineEventKind Kind { get; set; }
        public string Text { get; set; }
        public long Bytes { get; set; }
        public long TotalBytes { get; set; }
        public int OfferCount { get; set; }
        public long OfferTotalBytes { get; set; }
        public string OfferPath { get; set; }
        public string AuthenticatedPin { get; set; }
    }

    public sealed class EngineFileResult
    {
        public string DisplayName { get; set; }
        public long Bytes { get; set; }
        public bool Skipped { get; set; }
    }

    public sealed class OperationResult
    {
        public StatusKind Kind { get; set; }
        public string Title { get; set; }
        public string Detail { get; set; }
    }

    public sealed class ConfirmationSummary
    {
        public string Headline { get; set; }
        public string Intro { get; set; }
        public string Mode { get; set; }
        public string Address { get; set; }
        public string Behavior { get; set; }
        public string PinDisplay { get; set; }
        public string PathLabel { get; set; }
        public string Path { get; set; }
        public string Notice { get; set; }
        public string ApproveLabel { get; set; }
    }
}

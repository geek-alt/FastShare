using System.Threading;
using System.Threading.Tasks;

namespace FastShare.Windows.Tests
{
    /// <summary>Offline test double: no netsh or Wi-Fi activity; returns injected metadata immediately.</summary>
    internal sealed class StubWiFiBandDetector : IWiFiBandDetector
    {
        private int _calls;

        public StubWiFiBandDetector()
            : this(DefaultFiveGhz())
        {
        }

        public StubWiFiBandDetector(WiFiBandMetadata result)
        {
            Result = result ?? WiFiBandMetadata.Unknown;
        }

        public WiFiBandMetadata Result { get; set; }
        public int Calls { get { return Volatile.Read(ref _calls); } }

        public Task<WiFiBandMetadata> DetectAsync(CancellationToken cancellationToken)
        {
            Interlocked.Increment(ref _calls);
            if (cancellationToken.IsCancellationRequested) return Task.FromResult(WiFiBandMetadata.Unknown);
            return Task.FromResult(Result ?? WiFiBandMetadata.Unknown);
        }

        public static WiFiBandMetadata DefaultFiveGhz()
        {
            return new WiFiBandMetadata
            {
                CardModel = "Intel(R) Wi-Fi 6 AX201 160MHz",
                ActiveBand = WiFiBand.Band5,
                SupportedBandsKnown = true,
                Supported24 = true,
                Supported5 = true,
                P2pGo5GHz = true,
                P2pGo6GHz = false,
                SignalPercent = 82
            };
        }
    }
}

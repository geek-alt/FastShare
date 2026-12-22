using System;
using System.Collections.Generic;
using System.Net;
using System.Net.Sockets;

namespace FastShare.WiFiDirect.Windows
{
    internal sealed class EndpointObservation
    {
        public EndpointObservation(int pairCount, string addressFamily)
        {
            PairCount = pairCount;
            AddressFamily = addressFamily;
        }

        public int PairCount { get; private set; }
        public string AddressFamily { get; private set; }
    }

    internal static class EndpointPolicy
    {
        /// <summary>
        /// Requires exactly one unambiguous, numeric, non-loopback, non-unspecified,
        /// non-multicast endpoint pair with distinct addresses of the same family.
        /// Subnet overlap with infrastructure networks cannot be judged from this
        /// pair alone and needs independent observation by the caller.
        /// </summary>
        public static string Validate(IReadOnlyList<RawEndpointPair> pairs, out EndpointObservation observation)
        {
            observation = null;
            if (pairs == null || pairs.Count == 0) return "endpoint_pairs_missing";
            if (pairs.Count != 1) return "endpoint_pairs_ambiguous";

            RawEndpointPair pair = pairs[0];
            if (pair == null) return "endpoint_pair_invalid";
            if (string.IsNullOrWhiteSpace(pair.LocalAddress) || string.IsNullOrWhiteSpace(pair.RemoteAddress)) return "endpoint_pair_invalid";

            IPAddress local;
            IPAddress remote;
            if (!IPAddress.TryParse(pair.LocalAddress, out local) || !IPAddress.TryParse(pair.RemoteAddress, out remote))
                return "endpoint_pair_not_numeric";

            if (local.AddressFamily != remote.AddressFamily) return "endpoint_family_ambiguous";
            if (IsRejectedRange(local) || IsRejectedRange(remote)) return "endpoint_range_rejected";
            if (local.Equals(remote)) return "endpoint_local_equals_remote";

            observation = new EndpointObservation(1, local.AddressFamily == AddressFamily.InterNetwork ? "ipv4" : "ipv6");
            return null;
        }

        private static bool IsRejectedRange(IPAddress address)
        {
            if (IPAddress.IsLoopback(address)) return true;
            if (address.Equals(IPAddress.Any) || address.Equals(IPAddress.IPv6Any)) return true;
            if (address.Equals(IPAddress.Broadcast)) return true;
            if (address.AddressFamily == AddressFamily.InterNetworkV6)
            {
                return address.IsIPv6Multicast;
            }
            byte[] bytes = address.GetAddressBytes();
            return bytes.Length == 4 && bytes[0] >= 224 && bytes[0] <= 239;
        }
    }
}

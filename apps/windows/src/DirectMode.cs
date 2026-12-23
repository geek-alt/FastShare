using System;
using System.Collections.Generic;
using System.Linq;

namespace FastShare.Windows
{
    /// <summary>One bounded OS listing used by the first-class Wi-Fi Direct mode.</summary>
    internal sealed class DirectPeerScan
    {
        internal MainWindow.DirectReviewPeer[] Nearby = new MainWindow.DirectReviewPeer[0];
        internal MainWindow.DirectReviewPeer[] Paired = new MainWindow.DirectReviewPeer[0];
    }

    /// <summary>
    /// Pure peer matching rules for first-class Wi-Fi Direct. Windows only ever uses an OS
    /// association endpoint that matches the saved phone's exact name unambiguously, the
    /// peer already approved for that saved phone in this session, or an explicit picker choice.
    /// It never selects the first of several arbitrary nearby devices.
    /// </summary>
    internal static class DirectPeerResolver
    {
        internal static string CacheKey(DeviceProfile device)
        {
            return device == null ? null : (device.Id ?? string.Empty) + "|" + (device.Pin ?? string.Empty);
        }

        private static bool SameName(string left, string right)
        {
            if (string.IsNullOrWhiteSpace(left) || string.IsNullOrWhiteSpace(right)) return false;
            return string.Equals(left.Trim(), right.Trim(), StringComparison.OrdinalIgnoreCase);
        }

        // Android's default FastShare label prefixes the model and replaces spaces.
        // Match that alias only for existing OS pairings. TLS still checks the saved pin.
        private static bool MatchesName(MainWindow.DirectReviewPeer peer, string saved)
        {
            return SameName(peer.Name, saved) || (peer.IsPaired &&
                (SameName("FastShare-" + peer.Name.Trim().Replace(' ', '-'), saved) ||
                 SameName("FastShare " + peer.Name.Trim(), saved)));
        }

        /// <summary>Deduplicates by OS endpoint id, preferring a record whose pairing is already established.</summary>
        internal static List<MainWindow.DirectReviewPeer> All(DirectPeerScan scan)
        {
            List<MainWindow.DirectReviewPeer> result = new List<MainWindow.DirectReviewPeer>();
            if (scan == null) return result;
            Add(result, scan.Paired);
            Add(result, scan.Nearby);
            return result;
        }

        private static void Add(List<MainWindow.DirectReviewPeer> result, MainWindow.DirectReviewPeer[] records)
        {
            if (records == null) return;
            foreach (MainWindow.DirectReviewPeer record in records)
            {
                if (record == null || string.IsNullOrWhiteSpace(record.Id) || string.IsNullOrWhiteSpace(record.Name)) continue;
                int existing = result.FindIndex(p => string.Equals(p.Id, record.Id, StringComparison.Ordinal));
                if (existing < 0)
                {
                    result.Add(record);
                }
                else if (record.IsPaired && !result[existing].IsPaired)
                {
                    result[existing] = record;
                }
            }
        }

        /// <summary>Exactly one distinct OS peer carries the saved phone's name, otherwise null.</summary>
        internal static MainWindow.DirectReviewPeer UniqueExact(DirectPeerScan scan, string savedName)
        {
            List<MainWindow.DirectReviewPeer> exact = All(scan).Where(p => MatchesName(p, savedName)).ToList();
            return exact.Count == 1 ? exact[0] : null;
        }

        /// <summary>
        /// Auto-start safety: the only exact match must already be OS-paired. Never starts
        /// pairing or selects between several same-name endpoints.
        /// </summary>
        internal static MainWindow.DirectReviewPeer UniquePairedExact(DirectPeerScan scan, string savedName)
        {
            List<MainWindow.DirectReviewPeer> exact = All(scan).Where(p => MatchesName(p, savedName)).ToList();
            return exact.Count == 1 && exact[0].IsPaired ? exact[0] : null;
        }

        /// <summary>
        /// Resolves the peer for a saved phone: a peer previously resolved or explicitly chosen
        /// for this saved phone in this session wins (refreshed by id when still listed), otherwise
        /// exactly one exact-name OS match. Ambiguous or absent listings return null for a picker/wait.
        /// </summary>
        internal static MainWindow.DirectReviewPeer Resolve(DirectPeerScan scan, MainWindow.DirectReviewPeer cached, string savedName)
        {
            List<MainWindow.DirectReviewPeer> all = All(scan);
            if (cached != null && !string.IsNullOrWhiteSpace(cached.Id))
            {
                MainWindow.DirectReviewPeer fresh = all.FirstOrDefault(p => string.Equals(p.Id, cached.Id, StringComparison.Ordinal));
                if (fresh == null) return cached;
                if (cached.IsPaired && !fresh.IsPaired)
                {
                    // A Nearby listing can omit the paired flag for the very endpoint already known
                    // paired; keep that pairing knowledge (WinRT still verifies the device snapshot).
                    return new MainWindow.DirectReviewPeer
                    {
                        Id = fresh.Id, Name = fresh.Name, IsPaired = true, CanPair = true,
                        Device = fresh.Device ?? cached.Device
                    };
                }
                return fresh;
            }
            // A name alone never authorizes a new OS pairing. Show the picker instead.
            return UniquePairedExact(scan, savedName);
        }

        /// <summary>Only a paired phone not being ready yet is retried while waiting for Android to start hosting.</summary>
        internal static bool IsRetryableReceiveFailure(string message)
        {
            if (string.IsNullOrWhiteSpace(message)) return false;
            return message.IndexOf("Windows could not open a Direct link", StringComparison.OrdinalIgnoreCase) >= 0
                || message.IndexOf("Direct connection timed out", StringComparison.OrdinalIgnoreCase) >= 0
                || message.IndexOf("Windows Wi-Fi Direct connection failed", StringComparison.OrdinalIgnoreCase) >= 0;
        }
    }
}

using System;
using System.Collections.Generic;
using System.Globalization;
using System.Text;

namespace FastShare.WiFiDirect.Windows.Host
{
    internal sealed class EvidenceSnapshot
    {
        public string LocalIp;
        public string PeerIp;
        public int? InterfaceIndex;
        public ulong? TxBytes;
        public ulong? RxBytes;
        public string RouteCheck = "not_checked";
        public bool? GroupMember;

        public static EvidenceSnapshot Empty()
        {
            return new EvidenceSnapshot();
        }
    }

    internal static class HostCapabilities
    {
        // Fixed, identifier-free capability metadata. No runtime radio state is
        // queried here; radio/band support remains an operator/live check.
        public static string Json
        {
            get
            {
                return "{\"configs\":{\"B1-A\":\"supported\",\"B1-B\":\"supported\",\"B1-C\":\"supported\",\"B1-D\":\"supported\"},"
                    + "\"windows_client_5ghz_selector\":false,"
                    + "\"windows_go_band_selector\":false,"
                    + "\"fixed_windows_go_5ghz\":\"unsupported\","
                    + "\"five_ghz_windows_side\":\"not_selectable\","
                    + "\"five_ghz_client_restriction_only\":true,"
                    + "\"five_ghz_claimed\":false,"
                    + "\"b1_b_band_control\":\"android_client_join_restriction_only\"}";
            }
        }
    }

    internal static class ProtocolReply
    {
        public static string Build(
            string session,
            string config,
            long seq,
            string state,
            string reason,
            bool cleanupVerified,
            EvidenceSnapshot evidence,
            PairingApiMetadata pairing)
        {
            EvidenceSnapshot e = evidence ?? EvidenceSnapshot.Empty();
            StringBuilder sb = new StringBuilder(1024);
            sb.Append('{');
            sb.Append("\"session\":").Append(MiniJson.Quote(session ?? string.Empty));
            sb.Append(",\"config\":").Append(MiniJson.Quote(config ?? string.Empty));
            sb.Append(",\"seq\":").Append(seq.ToString(CultureInfo.InvariantCulture));
            sb.Append(",\"state\":").Append(MiniJson.Quote(state ?? "error"));
            sb.Append(",\"reason\":").Append(MiniJson.Quote(reason ?? "internal_error"));
            sb.Append(",\"cleanup_verified\":").Append(cleanupVerified ? "true" : "false");
            sb.Append(",\"evidence\":");
            AppendEvidence(sb, e, pairing);
            sb.Append('}');
            return sb.ToString();
        }

        private static void AppendEvidence(StringBuilder sb, EvidenceSnapshot e, PairingApiMetadata pairing)
        {
            sb.Append('{');
            sb.Append("\"local_ip\":").Append(NullableString(e.LocalIp));
            sb.Append(",\"peer_ip\":").Append(NullableString(e.PeerIp));
            sb.Append(",\"interface_index\":").Append(NullableInt(e.InterfaceIndex));
            sb.Append(",\"tx_bytes\":").Append(NullableULong(e.TxBytes));
            sb.Append(",\"rx_bytes\":").Append(NullableULong(e.RxBytes));
            // WinRT endpoint pairs expose no group PHY/channel/rate/group-membership
            // data. group_member is true only when an independent current Direct
            // membership observation bound the exact selected peer, Direct
            // interface/address and current WLAN independent-BSS state; otherwise
            // connected evidence is never emitted and group_member stays null.
            sb.Append(",\"frequency_mhz\":null");
            sb.Append(",\"width_mhz\":null");
            sb.Append(",\"tx_mbps\":null");
            sb.Append(",\"rx_mbps\":null");
            sb.Append(",\"group_member\":").Append(NullableBool(e.GroupMember));
            // Additive, documented metadata keys; the ten required evidence keys
            // above are always present.
            sb.Append(",\"route_check\":").Append(MiniJson.Quote(e.RouteCheck ?? "not_checked"));
            sb.Append(",\"pairing_api\":");
            AppendPairingApi(sb, pairing);
            sb.Append(",\"capabilities\":").Append(HostCapabilities.Json);
            sb.Append('}');
        }

        private static void AppendPairingApi(StringBuilder sb, PairingApiMetadata pairing)
        {
            bool available = pairing != null && pairing.Available;
            string[] methods = pairing != null && pairing.MethodsSupportedByApi != null ? pairing.MethodsSupportedByApi : new string[0];
            sb.Append("{\"available\":").Append(available ? "true" : "false");
            sb.Append(",\"methods_supported_by_api\":[");
            for (int i = 0; i < methods.Length; i++)
            {
                if (i > 0) sb.Append(',');
                sb.Append(MiniJson.Quote(methods[i]));
            }
            sb.Append(']');
            sb.Append(",\"methods_supported_by_adapter\":null");
            sb.Append(",\"metadata_only\":true");
            sb.Append(",\"enumeration_performed\":false");
            sb.Append(",\"pairing_performed\":false");
            sb.Append(",\"operator_flow\":").Append(MiniJson.Quote(pairing != null && pairing.OperatorFlow != null ? pairing.OperatorFlow : WinRtPairingApiMetadata.OperatorFlow));
            sb.Append('}');
        }

        private static string NullableString(string value)
        {
            return value == null ? "null" : MiniJson.Quote(value);
        }

        private static string NullableBool(bool? value)
        {
            return !value.HasValue ? "null" : (value.Value ? "true" : "false");
        }

        private static string NullableInt(int? value)
        {
            return value.HasValue ? value.Value.ToString(CultureInfo.InvariantCulture) : "null";
        }

        private static string NullableULong(ulong? value)
        {
            return value.HasValue ? value.Value.ToString(CultureInfo.InvariantCulture) : "null";
        }
    }
}

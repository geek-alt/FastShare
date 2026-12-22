using System;

namespace FastShare.WiFiDirect.Windows.Host
{
    /// <summary>
    /// Fixed bridge reply reason vocabulary shared with tools/direct_bridge.py
    /// (REASON_CODES). Internal policy reasons are collapsed into this finite
    /// set before any reply is written; raw internal codes, exception text and
    /// identifiers never leave the host.
    /// </summary>
    internal static class ProtocolReason
    {
        public const string Ok = "ok";
        public const string PendingConsent = "pending_consent";
        public const string UserDenied = "user_denied";
        public const string NotForeground = "not_foreground";
        public const string PermissionRequired = "permission_required";
        public const string PeerInvalid = "peer_invalid";
        public const string NotReady = "not_ready";
        public const string Busy = "busy";
        public const string Timeout = "timeout";
        public const string Cancelled = "cancelled";
        public const string CleanupFailed = "cleanup_failed";
        public const string CleanupUnverified = "cleanup_unverified";
        public const string TransportError = "transport_error";
        public const string ProtocolError = "protocol_error";
        public const string SessionMismatch = "session_mismatch";
        public const string SeqMismatch = "seq_mismatch";
        public const string Unsupported = "unsupported";
        public const string InternalError = "internal_error";

        private static readonly string[] FixedCodes =
        {
            Ok, PendingConsent, UserDenied, NotForeground, PermissionRequired, PeerInvalid,
            NotReady, Busy, Timeout, Cancelled, CleanupFailed, CleanupUnverified,
            TransportError, ProtocolError, SessionMismatch, SeqMismatch, Unsupported, InternalError
        };

        public static bool IsFixed(string code)
        {
            return Array.IndexOf(FixedCodes, code) >= 0;
        }

        public static string Map(string code)
        {
            if (string.IsNullOrEmpty(code)) return InternalError;
            if (IsFixed(code)) return code;
            switch (code)
            {
                case "session_mismatch": return SessionMismatch;
                case "seq_not_increasing": return SeqMismatch;
                case "peer_mismatch":
                case "peer_unapproved":
                case "peer_not_prepaired":
                case "peer_pairing_state_unknown":
                case "peer_ambiguous":
                case "peer_invalid":
                case "approved_peer_required":
                case "approved_peer_invalid": return PeerInvalid;
                case "approval_required": return PendingConsent;
                case "approval_mismatch": return UserDenied;
                case "unsupported_b1_b_fixed_windows_go_band":
                case "pairing_api_unavailable": return Unsupported;
                case "authorization_stale":
                case "preservation_lease_expired":
                case "lease_expired":
                case "stale_lease":
                case "consent_expired":
                case "session_max_duration_exceeded":
                case "advertising_timeout":
                case "peer_inspection_timeout":
                case "sampling_stalled":
                case "sample_age_exceeded":
                case "supervisor_heartbeat_lost":
                case "heartbeat_stale":
                case "probe_timeout":
                case "cleanup_timeout": return code == "cleanup_timeout" ? CleanupUnverified : Timeout;
                case "wifi_unavailable":
                case "wifi_disconnected":
                case "wifi_unknown":
                case "wifi_error":
                case "wifi_down":
                case "vpn_inactive":
                case "vpn_unknown":
                case "vpn_error":
                case "vpn_down":
                case "routes_missing":
                case "routes_changed":
                case "routes_unknown":
                case "routes_error":
                case "routes_down":
                case "foreground_lost":
                case "foreground_unknown":
                case "foreground_down":
                case "worker_inactive":
                case "worker_unknown":
                case "tcp_lost":
                case "tcp_unknown":
                case "tcp_down":
                case "association_lost":
                case "association_unknown":
                case "association_changed":
                case "association_down":
                case "probe_failed":
                case "thermal_high":
                case "thermal_unknown":
                case "mobile_growth":
                case "mobile_unknown":
                case "monitor_unavailable":
                case "monitor_not_started":
                case "monitor_guardian_error":
                case "membership_unavailable":
                case "membership_not_member":
                case "membership_peer_mismatch":
                case "membership_peer_ambiguous":
                case "membership_interface_mismatch":
                case "membership_interface_ambiguous":
                case "membership_address_mismatch":
                case "membership_not_direct":
                case "membership_wrong_mode":
                case "membership_mode_ambiguous":
                case "membership_binding_mismatch":
                case "membership_query_invalid":
                case "membership_watcher_unavailable":
                case "membership_watcher_not_ready":
                case "membership_watcher_revoked":
                case "membership_watcher_lost":
                case "membership_watcher_removed":
                case "membership_watcher_stopped":
                case "membership_watcher_ambiguous":
                case "membership_watcher_not_paired":
                case "membership_no_post_start_transition": return NotReady;
                case "permission_missing":
                case "permission_unknown": return PermissionRequired;
                case "unsupported": return Unsupported;
                case "cleanup_unverified": return CleanupUnverified;
                case "cleanup_failed": return CleanupFailed;
                case "cancelled": return Cancelled;
                case "issued_in_future":
                case "issued_invalid":
                case "approval_invalid":
                case "invalid_json":
                case "invalid_request":
                case "session_invalid":
                case "config_invalid":
                case "config_mismatch":
                case "seq_invalid":
                case "op_invalid":
                case "ttl_invalid":
                case "op_mismatch": return ProtocolError;
                case "prepare_required":
                case "invalid_state":
                case "renewal_rejected":
                case "session_closed":
                case "peer_inspection_failed":
                case "endpoint_invalid":
                case "endpoint_family_mismatch":
                case "endpoint_unavailable":
                case "endpoint_pairs_missing":
                case "endpoint_pairs_ambiguous":
                case "endpoint_pair_invalid":
                case "endpoint_pair_not_numeric":
                case "endpoint_family_ambiguous":
                case "endpoint_range_rejected":
                case "endpoint_local_equals_remote":
                case "interface_not_found":
                case "interface_ambiguous":
                case "route_mismatch":
                case "route_unavailable":
                case "counters_unavailable":
                case "probe_unavailable":
                case "wifi_direct_not_connected":
                case "wifi_direct_disconnected":
                case "wifi_direct_status_unknown":
                case "wifi_direct_connected":
                case "advertising_aborted":
                case "advertising_stopped":
                case "advertising_not_started":
                case "advertising_status_unknown":
                case "legacy_mode_not_disabled":
                case "autonomous_go_not_enabled":
                case "group_owner_notice_unknown":
                case "backend_returned_no_connection":
                case "backend_returned_no_group_owner":
                case "winrt_peer_inspection_failed":
                case "winrt_peer_pairing_query_failed":
                case "winrt_connect_failed":
                case "winrt_connect_returned_null":
                case "winrt_connection_handle_failed":
                case "winrt_connection_status_failed":
                case "winrt_connection_not_ready":
                case "winrt_endpoint_pairs_failed":
                case "winrt_endpoint_pairs_not_ready":
                case "winrt_advertise_failed":
                case "winrt_advertise_not_started":
                case "winrt_accept_failed": return NotReady;
                case "internal_error": return InternalError;
                case "ok":
                case "prepared":
                case "started":
                case "renewed":
                case "status":
                case "stopped":
                case "operator_stop":
                case "eof": return Ok;
                default: return InternalError;
            }
        }
    }
}

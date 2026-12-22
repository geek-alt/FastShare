using System;

namespace FastShare.WiFiDirect.Windows
{
    /// <summary>
    /// One explicit, time-bounded, single-role operator approval for one opaque peer id.
    /// The adapter never loads or persists approvals. The peer id is sensitive and is
    /// deliberately omitted from ToString and from every report.
    /// </summary>
    public sealed class ExplicitDiagnosticConsent
    {
        public const int MaxTrialIdLength = 128;
        public const int MaxPeerIdLength = 1024;

        public ExplicitDiagnosticConsent(
            string trialId,
            DiagnosticRole role,
            string approvedPeerDeviceId,
            DateTimeOffset issuedAtUtc,
            DateTimeOffset expiresAtUtc,
            bool operatorApproved)
        {
            if (!operatorApproved) throw new ArgumentException("consent_not_approved", "operatorApproved");
            if (!IsUsableText(trialId, MaxTrialIdLength)) throw new ArgumentException("consent_trial_id_invalid", "trialId");
            if (!role.IsDefined()) throw new ArgumentException("consent_role_invalid", "role");
            if (!IsUsableText(approvedPeerDeviceId, MaxPeerIdLength)) throw new ArgumentException("consent_peer_id_invalid", "approvedPeerDeviceId");
            if (issuedAtUtc.Offset != TimeSpan.Zero || expiresAtUtc.Offset != TimeSpan.Zero)
                throw new ArgumentException("consent_timestamp_not_utc");
            if (expiresAtUtc <= issuedAtUtc) throw new ArgumentException("consent_time_order_invalid");

            TrialId = trialId;
            Role = role;
            ApprovedPeerDeviceId = approvedPeerDeviceId;
            IssuedAtUtc = issuedAtUtc;
            ExpiresAtUtc = expiresAtUtc;
        }

        public string TrialId { get; private set; }

        public DiagnosticRole Role { get; private set; }

        /// <summary>Sensitive opaque WinRT DeviceInformation id. Never report or log it.</summary>
        public string ApprovedPeerDeviceId { get; private set; }

        public DateTimeOffset IssuedAtUtc { get; private set; }

        public DateTimeOffset ExpiresAtUtc { get; private set; }

        public override string ToString()
        {
            return "ExplicitDiagnosticConsent(role=" + Role.Code() + ")";
        }

        private static bool IsUsableText(string value, int maxLength)
        {
            if (string.IsNullOrWhiteSpace(value) || value.Length > maxLength) return false;
            for (int i = 0; i < value.Length; i++)
            {
                if (char.IsControl(value[i])) return false;
            }
            return true;
        }
    }
}

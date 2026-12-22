using System;

namespace FastShare.WiFiDirect.Windows
{
    /// <summary>
    /// In-memory, one-shot evidence that a preservation observer captured fresh,
    /// positive evidence for one session nonce and one diagnostic role. It is not
    /// a substitute for authentication of the observer: the host must only mint
    /// leases from live observations. Cached or replayed leases are refused by the
    /// sequence, newer-evidence and single-use rules in LeasePolicy.
    /// </summary>
    public sealed class PreservationLease
    {
        public PreservationLease(
            string leaseId,
            string sessionNonce,
            DiagnosticRole role,
            long sequence,
            DateTimeOffset evidenceCapturedAtUtc,
            DateTimeOffset issuedAtUtc,
            DateTimeOffset expiresAtUtc,
            bool positive)
        {
            if (string.IsNullOrWhiteSpace(leaseId) || leaseId.Length > 128 || HasControl(leaseId))
                throw new ArgumentException("lease_id_invalid", "leaseId");
            if (string.IsNullOrWhiteSpace(sessionNonce) || sessionNonce.Length > 256 || HasControl(sessionNonce))
                throw new ArgumentException("lease_nonce_invalid", "sessionNonce");
            if (!role.IsDefined()) throw new ArgumentException("lease_role_invalid", "role");
            if (sequence <= 0) throw new ArgumentException("lease_sequence_invalid", "sequence");
            if (evidenceCapturedAtUtc.Offset != TimeSpan.Zero || issuedAtUtc.Offset != TimeSpan.Zero || expiresAtUtc.Offset != TimeSpan.Zero)
                throw new ArgumentException("lease_timestamp_not_utc");
            if (issuedAtUtc < evidenceCapturedAtUtc || expiresAtUtc <= issuedAtUtc)
                throw new ArgumentException("lease_time_order_invalid");

            LeaseId = leaseId;
            SessionNonce = sessionNonce;
            Role = role;
            Sequence = sequence;
            EvidenceCapturedAtUtc = evidenceCapturedAtUtc;
            IssuedAtUtc = issuedAtUtc;
            ExpiresAtUtc = expiresAtUtc;
            Positive = positive;
        }

        /// <summary>Sensitive single-use id. Never report or log it.</summary>
        public string LeaseId { get; private set; }

        /// <summary>Sensitive session binding. Never report or log it.</summary>
        public string SessionNonce { get; private set; }

        public DiagnosticRole Role { get; private set; }

        public long Sequence { get; private set; }

        public DateTimeOffset EvidenceCapturedAtUtc { get; private set; }

        public DateTimeOffset IssuedAtUtc { get; private set; }

        public DateTimeOffset ExpiresAtUtc { get; private set; }

        public bool Positive { get; private set; }

        public override string ToString()
        {
            return "PreservationLease(role=" + Role.Code() + ", sequence=" + Sequence + ")";
        }

        private static bool HasControl(string value)
        {
            for (int i = 0; i < value.Length; i++) if (char.IsControl(value[i])) return true;
            return false;
        }
    }

    /// <summary>
    /// A status update from the preservation observer. A positive update never
    /// renews a lease. A negative or invalid update tears the session down.
    /// </summary>
    public sealed class PreservationStatusSignal
    {
        public PreservationStatusSignal(
            string sessionNonce,
            DiagnosticRole role,
            long sequence,
            DateTimeOffset observedAtUtc,
            bool positive,
            string reasonCode)
        {
            if (string.IsNullOrWhiteSpace(sessionNonce)) throw new ArgumentException("status_nonce_invalid", "sessionNonce");
            if (!role.IsDefined()) throw new ArgumentException("status_role_invalid", "role");
            if (sequence <= 0) throw new ArgumentException("status_sequence_invalid", "sequence");
            if (observedAtUtc.Offset != TimeSpan.Zero) throw new ArgumentException("status_timestamp_not_utc");
            if (reasonCode != null && !SafeCode.IsValid(reasonCode)) throw new ArgumentException("status_reason_invalid", "reasonCode");

            SessionNonce = sessionNonce;
            Role = role;
            Sequence = sequence;
            ObservedAtUtc = observedAtUtc;
            Positive = positive;
            ReasonCode = reasonCode;
        }

        /// <summary>Sensitive session binding. Never report or log it.</summary>
        public string SessionNonce { get; private set; }

        public DiagnosticRole Role { get; private set; }

        public long Sequence { get; private set; }

        public DateTimeOffset ObservedAtUtc { get; private set; }

        public bool Positive { get; private set; }

        /// <summary>Safe lower-case code or null when positive.</summary>
        public string ReasonCode { get; private set; }

        public override string ToString()
        {
            return "PreservationStatusSignal(role=" + Role.Code() + ", sequence=" + Sequence + ")";
        }
    }
}

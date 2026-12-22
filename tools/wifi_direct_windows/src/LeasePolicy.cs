using System;

namespace FastShare.WiFiDirect.Windows
{
    internal static class ConsentPolicy
    {
        public static string ValidateAtCreation(ExplicitDiagnosticConsent consent, DateTimeOffset now, WiFiDirectDiagnosticOptions options)
        {
            if (consent == null) return "consent_missing";
            if (consent.ExpiresAtUtc - consent.IssuedAtUtc > options.MaxConsentLifetime) return "consent_lifetime_too_long";
            if (consent.IssuedAtUtc > now + options.ClockSkew) return "consent_not_yet_valid";
            if (consent.ExpiresAtUtc <= now) return "consent_expired";
            return null;
        }

        public static string ValidateAtStart(ExplicitDiagnosticConsent consent, DateTimeOffset now, WiFiDirectDiagnosticOptions options)
        {
            if (consent == null) return "consent_missing";
            if (consent.ExpiresAtUtc - consent.IssuedAtUtc > options.MaxConsentLifetime) return "consent_lifetime_too_long";
            if (consent.IssuedAtUtc > now + options.ClockSkew) return "consent_not_yet_valid";
            if (consent.ExpiresAtUtc <= now) return "consent_expired";
            return null;
        }
    }

    internal static class LeasePolicy
    {
        /// <summary>
        /// Returns null only for a fresh, positive, role- and session-bound lease
        /// with a single-use id, increasing sequence and evidence newer than the
        /// previous accepted lease. No clock or backend is consulted here.
        /// </summary>
        public static string Validate(
            PreservationLease lease,
            string sessionNonce,
            DiagnosticRole role,
            DateTimeOffset now,
            WiFiDirectDiagnosticOptions options,
            PreservationLease previous,
            Func<string, bool> isConsumed)
        {
            if (lease == null) return "lease_missing";
            if (!lease.Positive) return "lease_not_positive";
            if (lease.Role != role) return "lease_role_mismatch";
            if (!SafeCode.FixedTimeEquals(lease.SessionNonce, sessionNonce)) return "lease_session_mismatch";
            if (isConsumed != null && isConsumed(lease.LeaseId)) return "lease_reused";

            if (previous != null)
            {
                if (lease.Sequence <= previous.Sequence) return "lease_sequence_not_increasing";
                if (lease.EvidenceCapturedAtUtc <= previous.EvidenceCapturedAtUtc) return "lease_cached_baseline";
                if (lease.IssuedAtUtc <= previous.IssuedAtUtc) return "lease_cached_baseline";
            }

            if (lease.EvidenceCapturedAtUtc > now + options.ClockSkew) return "lease_evidence_in_future";
            if (lease.IssuedAtUtc > now + options.ClockSkew) return "lease_issued_in_future";
            if (now - lease.EvidenceCapturedAtUtc > options.MaxLeaseAge) return "lease_evidence_stale";
            if (now - lease.IssuedAtUtc > options.MaxLeaseAge) return "lease_stale";
            if (lease.ExpiresAtUtc - lease.IssuedAtUtc > options.MaxLeaseLifetime) return "lease_lifetime_too_long";
            if (lease.ExpiresAtUtc <= now) return "lease_expired";
            if (lease.ExpiresAtUtc - now <= options.MinimumLeaseRemaining) return "lease_expiring_too_soon";
            return null;
        }
    }
}

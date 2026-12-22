//! Reusable two-ended supervised Direct diagnostic trial integration.
//!
//! This module wraps the existing `direct::Lease` and `direct::Trial` without
//! opening radios, configuring interfaces, selecting networks or issuing any
//! platform radio command. A caller/platform supervisor must supply fresh
//! evidence and temporary identities; this module only binds, charges, renews,
//! cancels and reports.
//!
//! Contract summary:
//! - **Pre-reserved shared attempt:** a coordinator charges one two-ended
//!   attempt (`ATTEMPT_BYTES` = 131,072 bytes, both directions) once in a
//!   shared configuration ledger before either end opens a socket. The ledger
//!   is irrevocable and never refunded on failure, retry or cancellation.
//!   Reusing the same session token is rejected. The resulting
//!   `ReservedAttempt` binds one nonzero session to symmetric server/client
//!   routes and splits into one server and one client permit. Each permit can
//!   claim its half of that reservation at most once.
//! - **Temporary identities:** every prepared end creates a fresh
//!   `ftx_transport::Identity` (never loaded from or saved to disk). Pair runs
//!   generate both identities and cross-pin their fingerprints. Pins may be
//!   exchanged out of band for independent end runs via
//!   `EndPermit::prepare(...).fingerprint()`.
//! - **Fresh evidence on the local monotonic clock:** `EvidenceProvider`
//!   supplies an `Observation` whose `oldest` is on the local monotonic
//!   (`Instant`) clock. The initial sample is validated before lease creation.
//!   A background renewer samples again every `EVIDENCE_RENEW_INTERVAL` and
//!   renews the lease; `None`, stale/future evidence, any false guard, zero or
//!   non-advancing sequences, or a route/session disagreement revokes the lease
//!   permanently. Evidence is never cached or replayed by this module.
//! - **Cancellation/revocation during blocking IO:** `CancelHandle::cancel()`
//!   is idempotent and immediately revokes every registered lease. The
//!   existing exchange watchdog observes revocation every 20 ms and shuts down
//!   the socket, interrupting blocked TLS handshakes and reads/writes. Listener
//!   accept loops poll every 20 ms; TCP connect remains bounded by its existing
//!   400 ms timeout.
//! - **Matching transcript and timing:** reports contain the 32-byte diagnostic
//!   transcript and local monotonic timing (`started`, `finished`,
//!   `elapsed`). `PairReport::verify` rejects mismatched transcripts, role or
//!   binding mismatches and inconsistent timing. Both ends must succeed and no
//!   cancellation may be observed before the pair is reported as success.
//! - **OS-selected source:** every `Trial` execution (including each supervised
//!   end) requires the same-process OS-selected IPv4 source to match the route
//!   before TCP bind/connect, before the exchange and after the exchange. That
//!   check is local OS routing only; it is neither peer authentication nor
//!   radio/interface proof. Independent interface, membership and preservation
//!   evidence remains mandatory through the Lease.
//!
//! No live radio command is exposed by this module. Offline tests use
//! loopback-only route bindings under `#[cfg(test)]`; the public production
//! binding constructor accepts only distinct private IPv4 endpoints and a
//! nonzero port.

use crate::direct::{Lease, Observation, Route, Supervisor, Trial, EACH};
use anyhow::{anyhow, bail, ensure, Context, Result};
use ftx_transport::Identity;
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::time::{Duration, Instant};

/// Bytes charged once for one two-ended attempt: 65,536 in each direction.
pub const ATTEMPT_BYTES: usize = 2 * EACH;
/// Maximum aggregate diagnostic payload bytes per configuration across retries.
pub const BUDGET_CAP_BYTES: usize = 10_000_000;
/// How often the fresh-evidence renewer samples the provider. Must remain well
/// below the 500 ms observation freshness bound.
pub const EVIDENCE_RENEW_INTERVAL: Duration = Duration::from_millis(100);

/// The two ends of one Direct diagnostic trial.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TrialEnd {
    /// Listener side (Android in the documented topology): binds `route.local:port`.
    Server,
    /// Connector side (Windows in the documented topology): connects from `route.local` to `route.peer:port`.
    Client,
}

/// Symmetric server/client route binding for one attempt. Both ends share one
/// port; each end's local address is the other end's peer address.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RouteBinding {
    server: Route,
    client: Route,
}

impl RouteBinding {
    /// Production constructor. Both endpoints must be distinct private IPv4
    /// addresses and the port must be nonzero. No DNS, loopback or fallback.
    pub fn new(server_local: Ipv4Addr, client_local: Ipv4Addr, port: u16) -> Result<Self> {
        ensure!(port != 0, "port required");
        ensure!(
            server_local.is_private() && client_local.is_private(),
            "private IPv4 endpoints required"
        );
        ensure!(server_local != client_local, "endpoints must differ");
        Ok(Self {
            server: Route {
                local: server_local,
                peer: client_local,
                port,
            },
            client: Route {
                local: client_local,
                peer: server_local,
                port,
            },
        })
    }

    /// Route from the server listener's perspective.
    pub fn server(&self) -> Route {
        self.server
    }

    /// Route from the client connector's perspective.
    pub fn client(&self) -> Route {
        self.client
    }

    /// Route from the given end's perspective.
    pub fn route(&self, end: TrialEnd) -> Route {
        match end {
            TrialEnd::Server => self.server,
            TrialEnd::Client => self.client,
        }
    }

    #[cfg(test)]
    pub(crate) fn loopback(port: u16) -> Result<Self> {
        ensure!(port != 0, "port required");
        let route = Route {
            local: Ipv4Addr::LOCALHOST,
            peer: Ipv4Addr::LOCALHOST,
            port,
        };
        Ok(Self {
            server: route,
            client: route,
        })
    }
}

/// One shared attempt binding: a nonzero session and symmetric route pair.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AttemptBinding {
    session: [u8; 16],
    routes: RouteBinding,
}

impl AttemptBinding {
    pub fn new(session: [u8; 16], routes: RouteBinding) -> Result<Self> {
        ensure!(session != [0; 16], "invalid session");
        Ok(Self { session, routes })
    }

    pub fn session(&self) -> [u8; 16] {
        self.session
    }

    pub fn routes(&self) -> RouteBinding {
        self.routes
    }

    pub fn route(&self, end: TrialEnd) -> Route {
        self.routes.route(end)
    }
}

/// Shared configuration ledger contract. Production may back this with a
/// durable local ledger; `AttemptLedger` is the thread-safe in-memory form for
/// tests and process-local coordination.
pub trait SharedLedger: Send + Sync {
    /// Atomically and irrevocably charge `ATTEMPT_BYTES` for `binding`.
    /// Must reject a session token that was already reserved and any charge
    /// exceeding the aggregate cap (10,000,000 bytes).
    fn reserve_attempt(&self, binding: &AttemptBinding) -> Result<()>;
}

struct LedgerState {
    used: usize,
    sessions: HashSet<[u8; 32]>,
}

/// Thread-safe in-memory shared ledger enforcing the aggregate byte cap and
/// one-shot session tokens (SHA-256 of the 16-byte session, matching the
/// coordinator's `reserve_trial` semantics).
pub struct AttemptLedger {
    cap: usize,
    state: Mutex<LedgerState>,
}

impl AttemptLedger {
    /// Maximum cap allowed: 10,000,000 bytes.
    pub const CAP: usize = BUDGET_CAP_BYTES;

    pub fn new() -> Self {
        Self {
            cap: Self::CAP,
            state: Mutex::new(LedgerState {
                used: 0,
                sessions: HashSet::new(),
            }),
        }
    }

    /// Construct a ledger with a smaller cap (for tests or bounded scopes).
    /// Caps above the 10,000,000-byte maximum are rejected.
    pub fn with_cap(cap: usize) -> Result<Self> {
        ensure!(cap <= Self::CAP, "budget cap exceeds {BUDGET_CAP_BYTES}");
        Ok(Self {
            cap,
            state: Mutex::new(LedgerState {
                used: 0,
                sessions: HashSet::new(),
            }),
        })
    }

    pub fn reserved_bytes(&self) -> usize {
        self.state
            .lock()
            .map(|state| state.used)
            .unwrap_or(self.cap)
    }

    pub fn remaining_bytes(&self) -> usize {
        self.state
            .lock()
            .map(|state| self.cap - state.used)
            .unwrap_or(0)
    }

    /// Charge one attempt and return its one-shot reservation.
    pub fn reserve(&self, binding: AttemptBinding) -> Result<ReservedAttempt> {
        ReservedAttempt::reserve(self, binding)
    }
}

impl Default for AttemptLedger {
    fn default() -> Self {
        Self::new()
    }
}

impl SharedLedger for AttemptLedger {
    fn reserve_attempt(&self, binding: &AttemptBinding) -> Result<()> {
        let token: [u8; 32] = Sha256::digest(binding.session()).into();
        let mut state = self
            .state
            .lock()
            .map_err(|_| anyhow!("attempt ledger lock poisoned"))?;
        ensure!(
            !state.sessions.contains(&token),
            "attempt session already reserved"
        );
        ensure!(
            state
                .used
                .checked_add(ATTEMPT_BYTES)
                .is_some_and(|next| next <= self.cap),
            "attempt budget cap exceeded"
        );
        state.sessions.insert(token);
        state.used += ATTEMPT_BYTES;
        Ok(())
    }
}

struct AttemptState {
    binding: AttemptBinding,
    claimed: Mutex<[bool; 2]>,
}

impl AttemptState {
    fn new(binding: AttemptBinding) -> Self {
        Self {
            binding,
            claimed: Mutex::new([false, false]),
        }
    }

    fn claim(&self, role: TrialEnd, route: Route, session: [u8; 16], total_bytes: usize) -> bool {
        if session != self.binding.session()
            || total_bytes != ATTEMPT_BYTES
            || route != self.binding.route(role)
        {
            return false;
        }
        let Ok(mut claimed) = self.claimed.lock() else {
            return false;
        };
        let slot = match role {
            TrialEnd::Server => &mut claimed[0],
            TrialEnd::Client => &mut claimed[1],
        };
        if *slot {
            return false;
        }
        *slot = true;
        true
    }
}

/// A pre-reserved, one-shot two-ended attempt. Creating it has already charged
/// the shared ledger; dropping it without running does not refund the charge.
pub struct ReservedAttempt {
    binding: AttemptBinding,
    state: Arc<AttemptState>,
}

impl ReservedAttempt {
    /// Charge `ledger` first, then create the one-shot attempt bound to
    /// `binding`. Fails closed if the ledger rejects the charge.
    pub fn reserve(ledger: &dyn SharedLedger, binding: AttemptBinding) -> Result<Self> {
        ledger.reserve_attempt(&binding)?;
        Ok(Self {
            binding,
            state: Arc::new(AttemptState::new(binding)),
        })
    }

    pub fn binding(&self) -> AttemptBinding {
        self.binding
    }

    /// Split the shared attempt into its server and client permits. Each permit
    /// can claim its role at most once; both use the same pre-reserved session
    /// and symmetric route binding.
    pub fn into_ends(self) -> (EndPermit, EndPermit) {
        let server = EndPermit {
            role: TrialEnd::Server,
            binding: self.binding,
            state: Arc::clone(&self.state),
        };
        let client = EndPermit {
            role: TrialEnd::Client,
            binding: self.binding,
            state: Arc::clone(&self.state),
        };
        (server, client)
    }

    /// In-process two-ended helper: generate fresh temporary identities, cross-
    /// pin them, run both ends concurrently over one shared reservation and
    /// return a verified report. If either end fails, the other end is
    /// cancelled promptly. Both ends must fail or both must succeed.
    pub fn run_pair<S: EvidenceProvider, C: EvidenceProvider>(
        self,
        server_provider: S,
        client_provider: C,
        cancel: &CancelHandle,
    ) -> Result<PairReport> {
        let (server_permit, client_permit) = self.into_ends();
        let binding = server_permit.binding();
        ensure!(
            binding == client_permit.binding(),
            "attempt binding mismatch"
        );
        cancel.ensure_active()?;

        let server_identity = TemporaryIdentity::generate()?;
        let client_identity = TemporaryIdentity::generate()?;
        let server_pin = server_identity.fingerprint();
        let client_pin = client_identity.fingerprint();
        ensure!(
            server_pin != client_pin,
            "temporary identities not distinct"
        );
        let server_end =
            server_permit.prepare_with(server_identity, client_pin, server_provider)?;
        let client_end =
            client_permit.prepare_with(client_identity, server_pin, client_provider)?;

        let pair_started = Instant::now();
        let (server_result, client_result) = std::thread::scope(|scope| {
            let (tx, rx) = mpsc::channel::<(TrialEnd, Result<EndReport>)>();
            let (ready_tx, ready_rx) = mpsc::channel::<()>();
            let server_tx = tx.clone();
            let client_tx = tx.clone();
            drop(tx);
            let server_cancel = cancel.clone();
            let client_cancel = cancel.clone();
            scope.spawn(move || {
                let notify = || {
                    let _ = ready_tx.send(());
                };
                let result = server_end.run_with_ready(&server_cancel, Some(&notify));
                let _ = server_tx.send((TrialEnd::Server, result));
            });

            let mut server_result: Option<Result<EndReport>> = None;
            let mut client_result: Option<Result<EndReport>> = None;
            let mut outstanding = 1usize;

            // Start the client only after the server listener is bound, or after
            // the server has already ended without binding (for example a
            // failed evidence provider). This avoids an early-connect race.
            match ready_rx.recv_timeout(Duration::from_secs(2)) {
                Ok(()) => {
                    outstanding += 1;
                    scope.spawn(move || {
                        let result = client_end.run_with_ready(&client_cancel, None);
                        let _ = client_tx.send((TrialEnd::Client, result));
                    });
                }
                Err(mpsc::RecvTimeoutError::Disconnected) => {
                    drop(client_end);
                    drop(client_tx);
                    drop(client_cancel);
                }
                Err(mpsc::RecvTimeoutError::Timeout) => {
                    cancel.cancel();
                    drop(client_end);
                    drop(client_tx);
                    drop(client_cancel);
                }
            }

            while outstanding > 0 {
                match rx.recv() {
                    Ok((TrialEnd::Server, result)) => {
                        if result.is_err() {
                            cancel.cancel();
                        }
                        server_result = Some(result);
                        outstanding -= 1;
                    }
                    Ok((TrialEnd::Client, result)) => {
                        if result.is_err() {
                            cancel.cancel();
                        }
                        client_result = Some(result);
                        outstanding -= 1;
                    }
                    Err(_) => {
                        // A thread ended without reporting; revoke the peer.
                        cancel.cancel();
                        break;
                    }
                }
            }
            (server_result, client_result)
        });
        let elapsed = pair_started.elapsed();

        let (server_report, client_report) = match (server_result, client_result) {
            (Some(Ok(server)), Some(Ok(client))) => (server, client),
            (server_result, client_result) => {
                let describe = |result: Option<Result<EndReport>>| match result {
                    Some(Ok(report)) => format!("ok ({} byte transcript)", report.transcript.len()),
                    Some(Err(error)) => format!("{error:#}"),
                    None => "no result".to_string(),
                };
                let status = if cancel.is_cancelled() {
                    "cancelled"
                } else {
                    "failed"
                };
                bail!(
                    "two-ended supervised Direct trial {status}: server: {}; client: {}",
                    describe(server_result),
                    describe(client_result)
                );
            }
        };
        ensure!(
            !cancel.is_cancelled(),
            "two-ended supervised Direct trial cancelled before completion"
        );

        let report = PairReport {
            binding,
            transcript: server_report.transcript,
            server: server_report,
            client: client_report,
            elapsed,
        };
        report.verify()?;
        Ok(report)
    }
}

/// One end's pre-reserved role permit. It can be prepared once and run once.
pub struct EndPermit {
    role: TrialEnd,
    binding: AttemptBinding,
    state: Arc<AttemptState>,
}

impl EndPermit {
    pub fn role(&self) -> TrialEnd {
        self.role
    }

    pub fn binding(&self) -> AttemptBinding {
        self.binding
    }

    /// Generate a fresh temporary identity and prepare this end. The returned
    /// `PreparedEnd::fingerprint()` is this end's temporary pin; exchange it
    /// out of band with the peer before calling `PreparedEnd::run`.
    pub fn prepare<P: EvidenceProvider>(
        self,
        peer_pin: [u8; 32],
        provider: P,
    ) -> Result<PreparedEnd<P>> {
        let identity = TemporaryIdentity::generate()?;
        self.prepare_with(identity, peer_pin, provider)
    }

    /// Generate a TemporaryIdentity first on each endpoint. Exchange fingerprints
    /// via the authenticated control channel bound to this session and its routes,
    /// then consume the same identity here. Never send the private identity.
    pub fn prepare_with<P: EvidenceProvider>(
        self,
        identity: TemporaryIdentity,
        peer_pin: [u8; 32],
        provider: P,
    ) -> Result<PreparedEnd<P>> {
        ensure!(
            peer_pin != [0; 32] && peer_pin != identity.fingerprint(),
            "peer pin must be nonzero and distinct from the temporary local identity"
        );
        Ok(PreparedEnd {
            role: self.role,
            binding: self.binding,
            state: self.state,
            identity,
            peer_pin,
            provider,
        })
    }
}

/// A fresh, in-memory-only identity generated for one attempt end. It is never
/// persisted or loaded from disk and is consumed by the trial.
pub struct TemporaryIdentity(Identity);

impl TemporaryIdentity {
    pub fn generate() -> Result<Self> {
        Ok(Self(Identity::generate()?))
    }

    pub fn fingerprint(&self) -> [u8; 32] {
        self.0.fingerprint()
    }

    fn into_identity(self) -> Identity {
        self.0
    }
}

/// Platform-supplied fresh evidence source on the local monotonic clock.
///
/// `observe` is called once before lease creation and again every
/// `EVIDENCE_RENEW_INTERVAL` to renew the lease. Implementations must return
/// a newly sampled observation (never a cached baseline), stamp `oldest` with
/// the local `Instant` clock, and return `None` whenever any required
/// preservation, membership, active-and-approved worker or thermal evidence
/// is missing, uncertain or contradictory. `observe` must return promptly (a
/// bounded snapshot, not a blocking OS query); blocking IO is bounded
/// independently by the lease freshness window and the exchange watchdog.
pub trait EvidenceProvider: Send {
    fn observe(&mut self, route: Route, session: [u8; 16]) -> Option<Observation>;
}

impl<F> EvidenceProvider for F
where
    F: FnMut(Route, [u8; 16]) -> Option<Observation> + Send,
{
    fn observe(&mut self, route: Route, session: [u8; 16]) -> Option<Observation> {
        self(route, session)
    }
}

struct CancelInner {
    cancelled: AtomicBool,
    next_id: AtomicU64,
    revokers: Mutex<HashMap<u64, Box<dyn Fn() + Send + Sync>>>,
}

/// Cloneable cancellation handle. `cancel()` is idempotent and immediately
/// revokes all leases registered to this handle, which interrupts blocked TLS
/// and stream IO through the existing exchange watchdog.
#[derive(Clone)]
pub struct CancelHandle {
    inner: Arc<CancelInner>,
}

impl Default for CancelHandle {
    fn default() -> Self {
        Self::new()
    }
}

impl CancelHandle {
    pub fn new() -> Self {
        Self {
            inner: Arc::new(CancelInner {
                cancelled: AtomicBool::new(false),
                next_id: AtomicU64::new(1),
                revokers: Mutex::new(HashMap::new()),
            }),
        }
    }

    pub fn cancel(&self) {
        if self.inner.cancelled.swap(true, Ordering::SeqCst) {
            return;
        }
        let revokers: Vec<Box<dyn Fn() + Send + Sync>> = {
            let mut map = self
                .inner
                .revokers
                .lock()
                .unwrap_or_else(|error| error.into_inner());
            map.drain().map(|(_, revoke)| revoke).collect()
        };
        for revoke in revokers {
            revoke();
        }
    }

    pub fn is_cancelled(&self) -> bool {
        self.inner.cancelled.load(Ordering::SeqCst)
    }

    fn ensure_active(&self) -> Result<()> {
        ensure!(!self.is_cancelled(), "cancelled");
        Ok(())
    }

    fn register(&self, revoke: Box<dyn Fn() + Send + Sync>) -> Result<CancelRegistration> {
        let mut map = self
            .inner
            .revokers
            .lock()
            .map_err(|_| anyhow!("cancel handle lock poisoned"))?;
        if self.inner.cancelled.load(Ordering::SeqCst) {
            drop(map);
            revoke();
            bail!("cancelled");
        }
        let id = self.inner.next_id.fetch_add(1, Ordering::SeqCst);
        map.insert(id, revoke);
        Ok(CancelRegistration {
            inner: Arc::clone(&self.inner),
            id,
        })
    }
}

struct CancelRegistration {
    inner: Arc<CancelInner>,
    id: u64,
}

impl Drop for CancelRegistration {
    fn drop(&mut self) {
        if let Ok(mut map) = self.inner.revokers.lock() {
            map.remove(&self.id);
        }
    }
}

/// One prepared end: fresh temporary identity, peer pin and evidence provider,
/// bound to one shared pre-reserved attempt.
pub struct PreparedEnd<P: EvidenceProvider> {
    role: TrialEnd,
    binding: AttemptBinding,
    state: Arc<AttemptState>,
    identity: TemporaryIdentity,
    peer_pin: [u8; 32],
    provider: P,
}

impl<P: EvidenceProvider> PreparedEnd<P> {
    pub fn role(&self) -> TrialEnd {
        self.role
    }

    pub fn binding(&self) -> AttemptBinding {
        self.binding
    }

    /// Temporary identity pin for this end (exchange out of band with the peer).
    pub fn fingerprint(&self) -> [u8; 32] {
        self.identity.fingerprint()
    }

    pub fn peer_pin(&self) -> [u8; 32] {
        self.peer_pin
    }

    /// Run this end under the one-shot permit, renewing evidence and honoring
    /// cancellation/revocation. On success, returns the transcript and local
    /// monotonic timing; any cancellation, evidence failure, guard denial or
    /// transcript mismatch returns an error.
    pub fn run(self, cancel: &CancelHandle) -> Result<EndReport> {
        self.run_with_ready(cancel, None)
    }

    fn run_with_ready(self, cancel: &CancelHandle, ready: Option<&dyn Fn()>) -> Result<EndReport> {
        let PreparedEnd {
            role,
            binding,
            state,
            identity,
            peer_pin,
            mut provider,
        } = self;
        let route = binding.route(role);
        let session = binding.session();

        let started = Instant::now();
        cancel.ensure_active()?;

        // Initial fresh evidence is validated before constructing a lease.
        let initial = sample_evidence(&mut provider, route, session)?;
        let local_pin = identity.fingerprint();
        ensure!(
            peer_pin != local_pin,
            "peer pin equals local temporary identity"
        );

        let state_for_debit = Arc::clone(&state);
        let debit: DebitCallback = Box::new(move |claimed_session, total| {
            state_for_debit.claim(role, route, claimed_session, total)
        });
        let lease = Arc::new(Lease::new(initial, debit)?);

        let weak_lease = Arc::downgrade(&lease);
        let registration = cancel.register(Box::new(move || {
            if let Some(lease) = weak_lease.upgrade() {
                lease.revoke();
            }
        }))?;

        let (stop_tx, stop_rx) = mpsc::channel::<()>();
        let renew_cancel = cancel.clone();
        let renew_lease = Arc::clone(&lease);
        let trial = Trial {
            route,
            session,
            peer_pin,
            server: role == TrialEnd::Server,
        };
        let identity = identity.into_identity();

        let (result, finished, renewals) = std::thread::scope(|scope| {
            let renew_handle = scope.spawn(move || -> usize {
                let mut renewals = 0usize;
                loop {
                    match stop_rx.recv_timeout(EVIDENCE_RENEW_INTERVAL) {
                        Ok(()) | Err(mpsc::RecvTimeoutError::Disconnected) => return renewals,
                        Err(mpsc::RecvTimeoutError::Timeout) => {}
                    }
                    if renew_cancel.is_cancelled() {
                        renew_lease.revoke();
                        return renewals;
                    }
                    let next = provider.observe(route, session);
                    let renewed = next.is_some_and(|observation| {
                        observation.route == route
                            && observation.session == session
                            && observation.is_fresh_at(Instant::now())
                            && renew_lease.renew(observation)
                    });
                    if !renewed {
                        renew_lease.revoke();
                        return renewals;
                    }
                    renewals += 1;
                }
            });

            let result = {
                #[cfg(test)]
                {
                    if route.local.is_loopback() && route.peer.is_loopback() {
                        trial.run_loopback_ready(identity, lease.as_ref(), ready)
                    } else {
                        trial.run_guarded_ready(identity, lease.as_ref(), ready)
                    }
                }
                #[cfg(not(test))]
                {
                    trial.run_guarded_ready(identity, lease.as_ref(), ready)
                }
            };
            let finished = Instant::now();
            let _ = stop_tx.send(());
            let renewals = renew_handle
                .join()
                .map_err(|_| anyhow!("evidence renewal thread failed"));
            (result, finished, renewals)
        });
        let renewals = renewals?;
        // A provider already in flight at socket completion can revoke the
        // lease while we join it. A completed transcript cannot override that.
        if result.is_ok() {
            ensure!(lease.current(route, session), "lease lost at completion");
        }
        drop(registration);

        let elapsed = finished
            .checked_duration_since(started)
            .ok_or_else(|| anyhow!("monotonic timing moved backwards"))?;
        match result {
            Ok(transcript) => {
                ensure!(
                    !cancel.is_cancelled(),
                    "cancelled before supervised Direct trial completion"
                );
                Ok(EndReport {
                    role,
                    binding,
                    transcript,
                    local_pin,
                    peer_pin,
                    timing: EndTiming {
                        started,
                        finished,
                        elapsed,
                    },
                    evidence_renewals: renewals,
                })
            }
            Err(error) => {
                if cancel.is_cancelled() {
                    Err(error).context("cancelled during supervised Direct trial")
                } else {
                    Err(error)
                }
            }
        }
    }
}

type DebitCallback = Box<dyn FnOnce([u8; 16], usize) -> bool + Send>;

fn sample_evidence<P: EvidenceProvider + ?Sized>(
    provider: &mut P,
    route: Route,
    session: [u8; 16],
) -> Result<Observation> {
    let observation = provider
        .observe(route, session)
        .ok_or_else(|| anyhow!("fresh evidence unavailable"))?;
    ensure!(
        observation.route == route,
        "evidence route mismatch: expected {:?}, got {:?}",
        route,
        observation.route
    );
    ensure!(observation.session == session, "evidence session mismatch");
    ensure!(
        observation.is_fresh_at(Instant::now()),
        "evidence stale or invalid"
    );
    Ok(observation)
}

/// Local monotonic timing for one end.
#[derive(Clone, Copy, Debug)]
pub struct EndTiming {
    /// Local `Instant` recorded when the prepared end started (before evidence
    /// sampling and lease creation).
    pub started: Instant,
    /// Local `Instant` recorded immediately after `Trial::run` returned.
    pub finished: Instant,
    /// `finished - started` on the local monotonic clock.
    pub elapsed: Duration,
}

/// Successful outcome for one end of a supervised trial.
#[derive(Clone, Copy, Debug)]
pub struct EndReport {
    pub role: TrialEnd,
    pub binding: AttemptBinding,
    /// 32-byte SHA-256 diagnostic transcript (the existing `Trial::run` proof).
    pub transcript: [u8; 32],
    /// Temporary identity pin generated for this attempt.
    pub local_pin: [u8; 32],
    /// Peer pin required for this attempt.
    pub peer_pin: [u8; 32],
    pub timing: EndTiming,
    /// Number of successful fresh-evidence lease renewals during the trial.
    pub evidence_renewals: usize,
}

/// Verified two-ended report. `transcript` is the common transcript; the two
/// ends' local timings remain separate because each end measures on its own
/// monotonic clock.
#[derive(Clone, Copy, Debug)]
pub struct PairReport {
    pub binding: AttemptBinding,
    pub transcript: [u8; 32],
    pub server: EndReport,
    pub client: EndReport,
    /// Coordinator-measured elapsed time from just before spawning both ends
    /// until both ends finished.
    pub elapsed: Duration,
}

impl PairReport {
    /// Reject role, binding, transcript or local timing inconsistencies.
    pub fn verify(&self) -> Result<()> {
        ensure!(self.server.role == TrialEnd::Server, "server role mismatch");
        ensure!(self.client.role == TrialEnd::Client, "client role mismatch");
        ensure!(
            self.server.binding == self.binding && self.client.binding == self.binding,
            "end binding mismatch"
        );
        ensure!(
            self.server.transcript == self.client.transcript,
            "end transcript mismatch"
        );
        ensure!(
            self.transcript == self.server.transcript,
            "joined transcript mismatch"
        );
        ensure!(
            self.server.local_pin != self.server.peer_pin
                && self.client.local_pin != self.client.peer_pin,
            "identity pins are not distinct"
        );
        ensure!(
            self.server.peer_pin == self.client.local_pin
                && self.client.peer_pin == self.server.local_pin,
            "cross-pinned temporary identities do not match"
        );
        for (name, report) in [("server", self.server), ("client", self.client)] {
            ensure!(
                report.timing.finished >= report.timing.started,
                "{name} timing order is invalid"
            );
            ensure!(
                report.timing.elapsed
                    == report.timing.finished.duration_since(report.timing.started),
                "{name} timing does not match its monotonic bounds"
            );
            ensure!(
                report.timing.elapsed <= self.elapsed,
                "{name} timing exceeds the pair interval"
            );
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::direct::OBSERVATION_MAX_AGE;
    use std::net::{SocketAddr, TcpListener, TcpStream};
    use std::sync::atomic::AtomicUsize;

    fn loopback_serial() -> std::sync::MutexGuard<'static, ()> {
        crate::direct::LOOPBACK_TEST_LOCK
            .lock()
            .unwrap_or_else(|error| error.into_inner())
    }

    fn free_loopback_port() -> u16 {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        listener.local_addr().unwrap().port()
    }

    fn test_binding(session: [u8; 16], port: u16) -> AttemptBinding {
        AttemptBinding::new(session, RouteBinding::loopback(port).unwrap()).unwrap()
    }

    fn healthy_observation(route: Route, session: [u8; 16]) -> Observation {
        Observation {
            route,
            session,
            oldest: Instant::now(),
            android_sequence: 1,
            windows_sequence: 1,
            station_and_internet_preserved: true,
            vpn_and_default_routes_unchanged: true,
            both_active_and_approved: true,
            both_members_and_on_link: true,
            thermal_and_cellular_ok: true,
        }
    }

    struct StepProvider {
        route: Route,
        session: [u8; 16],
        android_sequence: u64,
        windows_sequence: u64,
        valid_samples: Option<usize>,
        calls: Arc<AtomicUsize>,
    }

    impl StepProvider {
        fn healthy(route: Route, session: [u8; 16]) -> (Self, Arc<AtomicUsize>) {
            let calls = Arc::new(AtomicUsize::new(0));
            (
                Self {
                    route,
                    session,
                    android_sequence: 0,
                    windows_sequence: 0,
                    valid_samples: None,
                    calls: Arc::clone(&calls),
                },
                calls,
            )
        }

        fn limited(
            route: Route,
            session: [u8; 16],
            valid_samples: usize,
        ) -> (Self, Arc<AtomicUsize>) {
            let calls = Arc::new(AtomicUsize::new(0));
            (
                Self {
                    route,
                    session,
                    android_sequence: 0,
                    windows_sequence: 0,
                    valid_samples: Some(valid_samples),
                    calls: Arc::clone(&calls),
                },
                calls,
            )
        }
    }

    impl EvidenceProvider for StepProvider {
        fn observe(&mut self, route: Route, session: [u8; 16]) -> Option<Observation> {
            let call = self.calls.fetch_add(1, Ordering::SeqCst) + 1;
            if route != self.route || session != self.session {
                return None;
            }
            if self.valid_samples.is_some_and(|limit| call > limit) {
                return None;
            }
            self.android_sequence += 1;
            self.windows_sequence += 1;
            let mut observation = healthy_observation(self.route, self.session);
            observation.oldest = Instant::now();
            observation.android_sequence = self.android_sequence;
            observation.windows_sequence = self.windows_sequence;
            Some(observation)
        }
    }

    fn expected_transcript(session: [u8; 16]) -> [u8; 32] {
        let mut hash = Sha256::new();
        hash.update(b"FastShare diagnostic v1");
        hash.update(session);
        for label in ["windows_to_android", "android_to_windows"] {
            let seed = Sha256::digest(format!("{}:{label}", hex::encode(session)));
            hash.update(seed.repeat(EACH / 32));
        }
        hash.finalize().into()
    }

    fn connect_retry(port: u16) -> TcpStream {
        let deadline = Instant::now() + Duration::from_secs(3);
        let address = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
        loop {
            match TcpStream::connect_timeout(&address, Duration::from_millis(50)) {
                Ok(stream) => return stream,
                Err(_) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(5)),
                Err(error) => panic!("connect failed: {error}"),
            }
        }
    }

    #[test]
    fn route_and_binding_constructors_reject_invalid_endpoints() {
        let a = Ipv4Addr::new(192, 168, 49, 10);
        let b = Ipv4Addr::new(192, 168, 49, 11);
        assert!(RouteBinding::new(a, b, 0).is_err());
        assert!(RouteBinding::new(a, a, 8080).is_err());
        assert!(RouteBinding::new(Ipv4Addr::LOCALHOST, b, 8080).is_err());
        assert!(RouteBinding::new(a, Ipv4Addr::new(8, 8, 8, 8), 8080).is_err());
        let routes = RouteBinding::new(a, b, 8080).unwrap();
        assert_eq!(
            routes.server(),
            Route {
                local: a,
                peer: b,
                port: 8080
            }
        );
        assert_eq!(
            routes.client(),
            Route {
                local: b,
                peer: a,
                port: 8080
            }
        );
        assert_eq!(routes.route(TrialEnd::Server), routes.server());
        assert_eq!(routes.route(TrialEnd::Client), routes.client());
        assert!(AttemptBinding::new([0; 16], routes).is_err());
        let binding = AttemptBinding::new([1; 16], routes).unwrap();
        assert_eq!(binding.session(), [1; 16]);
        assert_eq!(binding.routes(), routes);
        assert!(RouteBinding::loopback(0).is_err());
    }

    #[test]
    fn shared_attempt_claims_once_per_role_only_with_matching_binding() {
        let routes = RouteBinding::new(
            Ipv4Addr::new(192, 168, 49, 10),
            Ipv4Addr::new(192, 168, 49, 11),
            8080,
        )
        .unwrap();
        let binding = AttemptBinding::new([7; 16], routes).unwrap();
        let state = AttemptState::new(binding);
        let server = binding.route(TrialEnd::Server);
        let client = binding.route(TrialEnd::Client);
        assert!(!state.claim(TrialEnd::Server, server, [8; 16], ATTEMPT_BYTES));
        assert!(!state.claim(TrialEnd::Server, server, [7; 16], EACH));
        assert!(!state.claim(TrialEnd::Server, client, [7; 16], ATTEMPT_BYTES));
        assert!(state.claim(TrialEnd::Server, server, [7; 16], ATTEMPT_BYTES));
        assert!(!state.claim(TrialEnd::Server, server, [7; 16], ATTEMPT_BYTES));
        assert!(state.claim(TrialEnd::Client, client, [7; 16], ATTEMPT_BYTES));
        assert!(!state.claim(TrialEnd::Client, client, [7; 16], ATTEMPT_BYTES));
    }

    #[test]
    fn ledger_charges_once_enforces_cap_and_rejects_replay() {
        let ledger = AttemptLedger::new();
        let binding = test_binding([1; 16], 40000);
        let attempt = ledger.reserve(binding).unwrap();
        assert_eq!(attempt.binding(), binding);
        assert_eq!(ledger.reserved_bytes(), ATTEMPT_BYTES);
        assert_eq!(ledger.remaining_bytes(), AttemptLedger::CAP - ATTEMPT_BYTES);
        assert!(ledger.reserve(binding).is_err());
        assert_eq!(ledger.reserved_bytes(), ATTEMPT_BYTES);
        // Same session with a different route is still a replay.
        assert!(ledger.reserve(test_binding([1; 16], 40001)).is_err());
        assert_eq!(ledger.reserved_bytes(), ATTEMPT_BYTES);
        // Dropping the reservation without running it never refunds.
        drop(attempt);
        assert_eq!(ledger.reserved_bytes(), ATTEMPT_BYTES);
        assert!(ledger.reserve(binding).is_err());

        assert!(AttemptLedger::with_cap(AttemptLedger::CAP + 1).is_err());
        let small = AttemptLedger::with_cap(2 * ATTEMPT_BYTES).unwrap();
        small.reserve(test_binding([2; 16], 40000)).unwrap();
        assert_eq!(small.remaining_bytes(), ATTEMPT_BYTES);
        assert!(small.reserve(test_binding([2; 16], 40000)).is_err());
        assert_eq!(small.remaining_bytes(), ATTEMPT_BYTES);
        small.reserve(test_binding([3; 16], 40000)).unwrap();
        assert_eq!(small.remaining_bytes(), 0);
        assert!(small.reserve(test_binding([4; 16], 40000)).is_err());
        assert_eq!(small.reserved_bytes(), 2 * ATTEMPT_BYTES);

        let full = AttemptLedger::new();
        let fitting = AttemptLedger::CAP / ATTEMPT_BYTES;
        assert_eq!(fitting, 76);
        for index in 0..fitting {
            let mut session = [0u8; 16];
            session[..8].copy_from_slice(&(index as u64 + 1).to_be_bytes());
            full.reserve(test_binding(session, 40000)).unwrap();
        }
        assert_eq!(full.reserved_bytes(), fitting * ATTEMPT_BYTES);
        assert!(full.remaining_bytes() < ATTEMPT_BYTES);
        let error = full
            .reserve(test_binding([0xFF; 16], 40000))
            .err()
            .expect("cap must reject");
        assert!(format!("{error:#}").contains("cap"), "{error:#}");
        assert_eq!(full.reserved_bytes(), fitting * ATTEMPT_BYTES);
    }

    #[test]
    fn initial_missing_stale_or_mismatched_evidence_fails_before_network() {
        let _serial = loopback_serial();
        let ledger = AttemptLedger::new();
        let probe = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = probe.local_addr().unwrap().port();

        #[derive(Clone, Copy)]
        enum Bad {
            Missing,
            Stale,
            Future,
            ZeroSequence,
            FalseFlag,
            WrongSession,
            WrongRoute,
        }
        let cases = [
            (Bad::Missing, "fresh evidence unavailable"),
            (Bad::Stale, "evidence stale or invalid"),
            (Bad::Future, "evidence stale or invalid"),
            (Bad::ZeroSequence, "evidence stale or invalid"),
            (Bad::FalseFlag, "evidence stale or invalid"),
            (Bad::WrongSession, "evidence session mismatch"),
            (Bad::WrongRoute, "evidence route mismatch"),
        ];
        for (index, (mode, expected)) in cases.into_iter().enumerate() {
            let session = [index as u8 + 1; 16];
            let binding = test_binding(session, port);
            let route = binding.route(TrialEnd::Server);
            let attempt = ledger.reserve(binding).unwrap();
            let (server, _client) = attempt.into_ends();
            let provider = move |_route: Route, _session: [u8; 16]| -> Option<Observation> {
                if matches!(mode, Bad::Missing) {
                    return None;
                }
                let mut observation = healthy_observation(route, session);
                match mode {
                    Bad::Missing => unreachable!(),
                    Bad::Stale => {
                        observation.oldest = Instant::now() - OBSERVATION_MAX_AGE;
                    }
                    Bad::Future => {
                        observation.oldest = Instant::now() + Duration::from_secs(1);
                    }
                    Bad::ZeroSequence => observation.android_sequence = 0,
                    Bad::FalseFlag => observation.thermal_and_cellular_ok = false,
                    Bad::WrongSession => observation.session = [200; 16],
                    Bad::WrongRoute => observation.route.peer = Ipv4Addr::new(127, 0, 0, 2),
                }
                Some(observation)
            };
            let prepared = server.prepare([9; 32], provider).unwrap();
            let cancel = CancelHandle::new();
            let error = prepared.run(&cancel).unwrap_err();
            let message = format!("{error:#}");
            assert!(
                message.contains(expected),
                "case {index}: expected {expected:?}, got {message}"
            );
            // The occupied port was never bound by the trial.
            assert!(TcpListener::bind((Ipv4Addr::LOCALHOST, port)).is_err());
        }
        assert_eq!(ledger.reserved_bytes(), cases.len() * ATTEMPT_BYTES);
    }

    #[test]
    fn two_ended_loopback_reports_matching_transcript_and_timing() {
        let _serial = loopback_serial();
        let ledger = AttemptLedger::new();
        let port = free_loopback_port();
        let session = [0x11; 16];
        let binding = test_binding(session, port);
        let attempt = ledger.reserve(binding).unwrap();
        let (server_provider, server_calls) =
            StepProvider::healthy(binding.route(TrialEnd::Server), session);
        let (client_provider, client_calls) =
            StepProvider::healthy(binding.route(TrialEnd::Client), session);
        let cancel = CancelHandle::new();
        let report = attempt
            .run_pair(server_provider, client_provider, &cancel)
            .unwrap();
        report.verify().unwrap();
        assert!(!cancel.is_cancelled());
        assert_eq!(report.server.transcript, report.client.transcript);
        assert_eq!(report.transcript, report.server.transcript);
        assert_eq!(report.transcript, expected_transcript(session));
        assert_eq!(report.server.role, TrialEnd::Server);
        assert_eq!(report.client.role, TrialEnd::Client);
        assert_eq!(report.server.binding, binding);
        assert_eq!(report.client.binding, binding);
        assert_eq!(report.server.local_pin, report.client.peer_pin);
        assert_eq!(report.client.local_pin, report.server.peer_pin);
        assert_ne!(report.server.local_pin, report.client.local_pin);
        for end in [&report.server, &report.client] {
            assert!(end.timing.finished >= end.timing.started);
            assert_eq!(
                end.timing.elapsed,
                end.timing.finished.duration_since(end.timing.started)
            );
            assert!(end.timing.elapsed > Duration::ZERO);
            assert!(end.timing.elapsed <= report.elapsed);
        }
        assert!(report.elapsed > Duration::ZERO);
        assert_eq!(
            server_calls.load(Ordering::SeqCst),
            1 + report.server.evidence_renewals
        );
        assert_eq!(
            client_calls.load(Ordering::SeqCst),
            1 + report.client.evidence_renewals
        );
        assert_eq!(ledger.reserved_bytes(), ATTEMPT_BYTES);
        assert!(ledger.reserve(binding).is_err());

        // A second attempt gets fresh temporary identities, a new session and a
        // different transcript, while charging the shared ledger again.
        let session2 = [0x22; 16];
        let port2 = free_loopback_port();
        let binding2 = test_binding(session2, port2);
        let attempt2 = ledger.reserve(binding2).unwrap();
        let (server2, _) = StepProvider::healthy(binding2.route(TrialEnd::Server), session2);
        let (client2, _) = StepProvider::healthy(binding2.route(TrialEnd::Client), session2);
        let mut report2 = attempt2
            .run_pair(server2, client2, &CancelHandle::new())
            .unwrap();
        assert_ne!(report2.server.local_pin, report.server.local_pin);
        assert_ne!(report2.client.local_pin, report.client.local_pin);
        assert_ne!(report2.server.peer_pin, report.server.peer_pin);
        assert_ne!(report2.transcript, report.transcript);
        assert!(report2.server.timing.started >= report.server.timing.finished);
        assert_eq!(ledger.reserved_bytes(), 2 * ATTEMPT_BYTES);
        assert!(ledger.reserve(binding2).is_err());

        // Tampered transcript is rejected by verification.
        report2.client.transcript[0] ^= 1;
        assert!(report2.verify().is_err());
    }

    #[test]
    fn cancel_before_pair_never_opens_sockets_and_keeps_charge() {
        let _serial = loopback_serial();
        let ledger = AttemptLedger::new();
        let held = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        held.set_nonblocking(true).unwrap();
        let port = held.local_addr().unwrap().port();
        let session = [3; 16];
        let binding = test_binding(session, port);
        let attempt = ledger.reserve(binding).unwrap();
        let (server_provider, _) = StepProvider::healthy(binding.route(TrialEnd::Server), session);
        let (client_provider, _) = StepProvider::healthy(binding.route(TrialEnd::Client), session);
        let cancel = CancelHandle::new();
        cancel.cancel();
        cancel.cancel(); // idempotent
        let error = attempt
            .run_pair(server_provider, client_provider, &cancel)
            .unwrap_err();
        let message = format!("{error:#}");
        assert!(message.contains("cancelled"), "{message}");
        assert_eq!(
            held.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
        assert_eq!(ledger.reserved_bytes(), ATTEMPT_BYTES);
        assert!(ledger.reserve(binding).is_err());
    }

    #[test]
    fn cancellation_interrupts_blocking_handshake_during_renewal() {
        let _serial = loopback_serial();
        let ledger = AttemptLedger::new();
        let port = free_loopback_port();
        let session = [4; 16];
        let binding = test_binding(session, port);
        let attempt = ledger.reserve(binding).unwrap();
        let (server_permit, _client_permit) = attempt.into_ends();
        let route = binding.route(server_permit.role());
        let (provider, calls) = StepProvider::healthy(route, session);
        let prepared = server_permit.prepare([9; 32], provider).unwrap();
        let cancel = CancelHandle::new();
        let cancel_thread = cancel.clone();
        let handle = std::thread::spawn(move || prepared.run(&cancel_thread));

        // Raw TCP client accepts the transport but never performs TLS, so the
        // server blocks inside its handshake read while evidence renews.
        let _raw_peer = connect_retry(port);
        let deadline = Instant::now() + Duration::from_secs(3);
        while calls.load(Ordering::SeqCst) < 2 && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(
            calls.load(Ordering::SeqCst) >= 2,
            "lease was not renewed while the handshake was blocked"
        );

        let before = Instant::now();
        cancel.cancel();
        let error = handle.join().unwrap().unwrap_err();
        let latency = before.elapsed();
        let message = format!("{error:#}");
        assert!(message.contains("cancelled"), "{message}");
        assert!(
            latency < Duration::from_secs(1),
            "cancellation took {latency:?} while blocked in TLS handshake"
        );
        assert_eq!(ledger.reserved_bytes(), ATTEMPT_BYTES);
    }

    #[test]
    fn failed_renewal_revokes_lease_during_blocking_handshake() {
        let _serial = loopback_serial();
        let ledger = AttemptLedger::new();
        let port = free_loopback_port();
        let session = [5; 16];
        let binding = test_binding(session, port);
        let attempt = ledger.reserve(binding).unwrap();
        let (server_permit, _client_permit) = attempt.into_ends();
        let route = binding.route(server_permit.role());
        // Two valid samples (initial + first renewal); the next renewal returns None.
        let (provider, calls) = StepProvider::limited(route, session, 2);
        let prepared = server_permit.prepare([9; 32], provider).unwrap();
        let cancel = CancelHandle::new();
        let worker_cancel = cancel.clone();
        let started = Instant::now();
        let handle = std::thread::spawn(move || prepared.run(&worker_cancel));
        let _raw_peer = connect_retry(port);
        let error = handle.join().unwrap().unwrap_err();
        let elapsed = started.elapsed();
        let message = format!("{error:#}");
        assert!(
            calls.load(Ordering::SeqCst) >= 3,
            "renewal failure was not sampled: {}",
            calls.load(Ordering::SeqCst)
        );
        assert!(!cancel.is_cancelled());
        assert!(
            message.contains("supervisor stopped")
                || message.contains("revoked")
                || message.contains("expired"),
            "{message}"
        );
        assert!(
            elapsed < Duration::from_secs(2),
            "failed renewal revocation was too slow: {elapsed:?}"
        );
        assert_eq!(ledger.reserved_bytes(), ATTEMPT_BYTES);
    }

    #[test]
    fn pair_failure_cancels_other_end_promptly_and_keeps_charge() {
        let _serial = loopback_serial();
        let ledger = AttemptLedger::new();
        let port = free_loopback_port();
        let session = [6; 16];
        let binding = test_binding(session, port);
        let attempt = ledger.reserve(binding).unwrap();
        let server_provider = |_route: Route, _session: [u8; 16]| -> Option<Observation> { None };
        let (client_provider, _) = StepProvider::healthy(binding.route(TrialEnd::Client), session);
        let cancel = CancelHandle::new();
        let started = Instant::now();
        let error = attempt
            .run_pair(server_provider, client_provider, &cancel)
            .unwrap_err();
        let elapsed = started.elapsed();
        let message = format!("{error:#}");
        assert!(message.contains("fresh evidence unavailable"), "{message}");
        assert!(cancel.is_cancelled());
        assert!(
            elapsed < Duration::from_secs(2),
            "peer cancellation took {elapsed:?}"
        );
        assert_eq!(ledger.reserved_bytes(), ATTEMPT_BYTES);
        assert!(ledger.reserve(binding).is_err());
    }

    #[test]
    fn independent_ends_exchange_pins_before_preparing() {
        let binding = test_binding([42; 16], 40000);
        let ledger = AttemptLedger::new();
        let (server, client) = ledger.reserve(binding).unwrap().into_ends();
        let a = TemporaryIdentity::generate().unwrap();
        let b = TemporaryIdentity::generate().unwrap();
        let (a_pin, b_pin) = (a.fingerprint(), b.fingerprint());
        let left = server.prepare_with(a, b_pin, |_, _| None).unwrap();
        let right = client.prepare_with(b, a_pin, |_, _| None).unwrap();
        assert_eq!(left.fingerprint(), right.peer_pin());
        assert_eq!(right.fingerprint(), left.peer_pin());
        assert_eq!(ledger.reserved_bytes(), ATTEMPT_BYTES);
        let invalid = ledger.reserve(test_binding([43; 16], 40000)).unwrap();
        assert!(invalid.into_ends().0.prepare([0; 32], |_, _| None).is_err());
    }

    #[test]
    fn temporary_identity_is_fresh_and_peer_pin_cannot_equal_local() {
        let first = TemporaryIdentity::generate().unwrap();
        let second = TemporaryIdentity::generate().unwrap();
        assert_ne!(first.fingerprint(), second.fingerprint());
        let routes = RouteBinding::loopback(40000).unwrap();
        let binding = AttemptBinding::new([7; 16], routes).unwrap();
        let ledger = AttemptLedger::new();
        let permit = ledger.reserve(binding).unwrap().into_ends().0;
        let pin = first.fingerprint();
        let error = permit.prepare_with(first, pin, |_, _| None).err().unwrap();
        assert!(format!("{error:#}").contains("peer pin"));
    }
}

//! One-shot diagnostic lane. Neither socket addresses nor TLS prove P2P membership.
//! The caller owns radio lifecycle, continuously collected evidence and the
//! durable aggregate budget. No DNS, default-network retry or network binding API.
//!
//! `Trial` also requires the same-process OS-selected IPv4 source to match
//! `route.local` before TCP bind/connect, before the exchange and after the
//! exchange, using an unbound wildcard UDP connect to the exact numeric peer
//! port (no packets, no interface-specific bind, no fallback). That local route
//! observation is neither peer authentication nor radio/interface proof;
//! independent pins, membership evidence and the `Lease` remain mandatory.
use anyhow::{bail, ensure, Result};
use ftx_transport::{accept, connect, Identity};
use sha2::{Digest, Sha256};
use socket2::{Domain, Protocol, Socket, Type};
use std::io::{Read, Write};
use std::net::{Ipv4Addr, Shutdown, SocketAddr, SocketAddrV4, TcpListener, TcpStream};
use std::sync::mpsc;
use std::time::{Duration, Instant};

pub const EACH: usize = 65536;
/// Maximum payload bytes a single Direct file-data-plane attempt may precharge.
pub const FILE_BYTES_MAX: usize = 100_000_000_000;
#[cfg(test)]
pub(crate) static LOOPBACK_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
/// Maximum age of an observation on the local monotonic clock.
pub const OBSERVATION_MAX_AGE: Duration = Duration::from_millis(500);
const LIMIT: Duration = Duration::from_secs(5);
const TICK: Duration = Duration::from_millis(20);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Route {
    pub local: Ipv4Addr,
    pub peer: Ipv4Addr,
    pub port: u16,
}

/// A nonblocking snapshot of both preservation guards, interface membership,
/// socket route and session ownership. Unknown, stale or revoked means false.
pub(crate) trait Supervisor: Sync {
    fn current(&self, route: Route, session: [u8; 16]) -> bool;
    /// Atomically debit both directions against the same configuration ledger.
    /// No refunds on failed handshakes, retries or cancellation.
    fn reserve_pair(&self, session: [u8; 16], each: usize) -> bool;
    /// Atomically debit one real file payload (1..=`FILE_BYTES_MAX` bytes)
    /// against the same single-use configuration ledger. Diagnostic-only
    /// supervisors that do not implement this fail closed.
    fn reserve_file(&self, _session: [u8; 16], _bytes: usize) -> bool {
        false
    }
}

/// Issued only by the platform supervisor after checking BOTH native samples.
/// `oldest` includes collection, clock uncertainty and transport lag on this clock.
#[derive(Clone, Copy)]
pub struct Observation {
    pub route: Route,
    pub session: [u8; 16],
    pub oldest: Instant,
    pub android_sequence: u64,
    pub windows_sequence: u64,
    pub station_and_internet_preserved: bool,
    pub vpn_and_default_routes_unchanged: bool,
    /// Both peers independently verified fresh worker activity and manual
    /// consent; UI focus alone does not satisfy this guard.
    pub both_active_and_approved: bool,
    pub both_members_and_on_link: bool,
    pub thermal_and_cellular_ok: bool,
}

impl Observation {
    /// True only if this observation is fresh and every guard is positive at
    /// `now` on the local monotonic clock. Future-dated and unknown values fail.
    pub fn is_fresh_at(self, now: Instant) -> bool {
        self.valid(now)
    }

    fn valid(self, now: Instant) -> bool {
        now.checked_duration_since(self.oldest)
            .is_some_and(|age| age < OBSERVATION_MAX_AGE)
            && self.android_sequence > 0
            && self.windows_sequence > 0
            && self.station_and_internet_preserved
            && self.vpn_and_default_routes_unchanged
            && self.both_active_and_approved
            && self.both_members_and_on_link
            && self.thermal_and_cellular_ok
    }
}

/// One lease per attempt. A stale observation or any disagreement permanently
/// revokes it. The reservation callback must debit the shared configuration
/// ledger, including earlier attempts; it is called at most once per lease.
pub struct Lease<F> {
    state: std::sync::Mutex<Option<Observation>>,
    debit: std::sync::Mutex<Option<F>>,
}

impl<F: FnOnce([u8; 16], usize) -> bool + Send> Lease<F> {
    pub fn new(initial: Observation, debit: F) -> Result<Self> {
        ensure!(
            initial.valid(Instant::now()) && initial.session != [0; 16],
            "unverified baseline"
        );
        Ok(Self {
            state: std::sync::Mutex::new(Some(initial)),
            debit: std::sync::Mutex::new(Some(debit)),
        })
    }
    pub fn revoke(&self) {
        if let Ok(mut state) = self.state.lock() {
            *state = None;
        }
    }
    pub fn renew(&self, next: Observation) -> bool {
        let Ok(mut state) = self.state.lock() else {
            return false;
        };
        let Some(old) = state.take() else {
            return false;
        };
        let now = Instant::now();
        if old.valid(now)
            && next.valid(now)
            && old.session == next.session
            && old.route == next.route
            && next.android_sequence > old.android_sequence
            && next.windows_sequence > old.windows_sequence
            && next.oldest > old.oldest
        {
            *state = Some(next);
            return true;
        }
        false
    }
}

impl<F: FnOnce([u8; 16], usize) -> bool + Send> Supervisor for Lease<F> {
    fn current(&self, route: Route, session: [u8; 16]) -> bool {
        let Ok(mut state) = self.state.lock() else {
            return false;
        };
        if state
            .is_some_and(|s| s.valid(Instant::now()) && s.route == route && s.session == session)
        {
            return true;
        }
        *state = None;
        false
    }
    fn reserve_pair(&self, session: [u8; 16], each: usize) -> bool {
        let Some(debit) = self.debit.lock().ok().and_then(|mut slot| slot.take()) else {
            return false;
        };
        let valid = self
            .state
            .lock()
            .is_ok_and(|s| s.is_some_and(|o| o.session == session && o.valid(Instant::now())));
        valid && each == EACH && debit(session, 2 * EACH)
    }
    fn reserve_file(&self, session: [u8; 16], bytes: usize) -> bool {
        let Some(debit) = self.debit.lock().ok().and_then(|mut slot| slot.take()) else {
            return false;
        };
        let valid = self
            .state
            .lock()
            .is_ok_and(|s| s.is_some_and(|o| o.session == session && o.valid(Instant::now())));
        valid && (1..=FILE_BYTES_MAX).contains(&bytes) && debit(session, bytes)
    }
}
pub struct Trial {
    pub route: Route,
    pub session: [u8; 16],
    pub peer_pin: [u8; 32],
    pub server: bool,
}

/// Ask the local OS IPv4 routing table which source address it would select
/// for the exact numeric peer endpoint. This is a same-process observation: a
/// fresh unbound wildcard IPv4 UDP socket is connected to `peer` without
/// sending any datagram, binding an interface or falling back to another
/// route. Only an unambiguous, non-unspecified IPv4 source is returned.
///
/// This is only a local OS route-selection check. It is not peer
/// authentication, interface/radio membership, or proof of a Wi-Fi Direct
/// path; independent TLS pins, membership checks and counters remain required.
pub fn os_selected_ipv4_source(peer: SocketAddrV4) -> Result<Ipv4Addr> {
    ensure!(peer.port() != 0, "exact numeric peer port required");
    let socket = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
    // Deliberately unbound: never bind a specific interface or address here.
    // UDP connect performs the OS route lookup; no packet is transmitted.
    let target: socket2::SockAddr = SocketAddr::from(peer).into();
    socket.connect(&target)?;
    let local = socket.local_addr()?;
    let Some(local) = local.as_socket_ipv4() else {
        bail!("OS-selected source is not IPv4");
    };
    ensure!(
        !local.ip().is_unspecified(),
        "OS-selected source is unspecified"
    );
    ensure!(local.port() != 0, "OS-selected source port is unspecified");
    Ok(*local.ip())
}

pub(crate) fn probe_os_selected_source(route: &Route) -> Result<Ipv4Addr> {
    os_selected_ipv4_source(SocketAddrV4::new(route.peer, route.port))
}

pub(crate) fn validate_connected(stream: &TcpStream, route: Route, server: bool) -> Result<()> {
    let local = stream.local_addr()?;
    let peer = stream.peer_addr()?;
    let (SocketAddr::V4(local), SocketAddr::V4(peer)) = (local, peer) else {
        bail!("IPv4 endpoints required");
    };
    ensure!(
        *local.ip() == route.local
            && *peer.ip() == route.peer
            && if server {
                local.port() == route.port
            } else {
                peer.port() == route.port
            },
        "endpoint changed"
    );
    Ok(())
}

impl Trial {
    /// Run one trial end. Before TCP bind/connect, before the TLS exchange and
    /// after the exchange, the same-process OS-selected IPv4 source for the
    /// exact numeric peer endpoint must equal `route.local`; mismatch or
    /// uncertainty fails closed. That check is local OS routing only, not peer
    /// authentication, interface membership or Wi-Fi Direct radio proof.
    pub fn run<F: FnOnce([u8; 16], usize) -> bool + Send>(
        self,
        identity: Identity,
        guard: &Lease<F>,
    ) -> Result<[u8; 32]> {
        self.run_guarded(identity, guard)
    }
    fn run_guarded(self, identity: Identity, guard: &dyn Supervisor) -> Result<[u8; 32]> {
        self.run_with(identity, guard, false, &mut probe_os_selected_source, None)
    }

    pub(crate) fn run_guarded_ready<F: FnOnce([u8; 16], usize) -> bool + Send>(
        self,
        identity: Identity,
        guard: &Lease<F>,
        ready: Option<&dyn Fn()>,
    ) -> Result<[u8; 32]> {
        self.run_with(identity, guard, false, &mut probe_os_selected_source, ready)
    }

    #[cfg(test)]
    pub(crate) fn run_loopback_ready<F: FnOnce([u8; 16], usize) -> bool + Send>(
        self,
        identity: Identity,
        guard: &Lease<F>,
        ready: Option<&dyn Fn()>,
    ) -> Result<[u8; 32]> {
        self.run_with(identity, guard, true, &mut probe_os_selected_source, ready)
    }

    #[cfg(test)]
    pub(crate) fn run_loopback_with_probe(
        self,
        identity: Identity,
        guard: &dyn Supervisor,
        probe: &mut dyn FnMut(&Route) -> Result<Ipv4Addr>,
    ) -> Result<[u8; 32]> {
        self.run_with(identity, guard, true, probe, None)
    }

    #[cfg(test)]
    pub(crate) fn run_loopback_with_probe_ready(
        self,
        identity: Identity,
        guard: &dyn Supervisor,
        probe: &mut dyn FnMut(&Route) -> Result<Ipv4Addr>,
        ready: Option<&dyn Fn()>,
    ) -> Result<[u8; 32]> {
        self.run_with(identity, guard, true, probe, ready)
    }

    fn run_with(
        self,
        identity: Identity,
        guard: &dyn Supervisor,
        allow_loopback: bool,
        probe: &mut dyn FnMut(&Route) -> Result<Ipv4Addr>,
        ready: Option<&dyn Fn()>,
    ) -> Result<[u8; 32]> {
        let r = self.route;
        let route_ok = if allow_loopback {
            r.local.is_loopback() && r.peer.is_loopback() && r.port != 0
        } else {
            r.local.is_private() && r.peer.is_private() && r.local != r.peer && r.port != 0
        };
        ensure!(route_ok, "invalid route");
        ensure!(
            self.session != [0; 16] && self.peer_pin != identity.fingerprint(),
            "invalid session"
        );
        let ok = || guard.current(r, self.session);
        ensure!(
            ok() && guard.reserve_pair(self.session, EACH) && ok(),
            "guard or budget denied"
        );
        let check_source = |probe: &mut dyn FnMut(&Route) -> Result<Ipv4Addr>| -> Result<()> {
            let selected = probe(&r)?;
            ensure!(
                selected == r.local,
                "OS-selected source {selected} does not match route local {}",
                r.local
            );
            Ok(())
        };
        let until = Instant::now() + LIMIT;
        let active = || Instant::now() < until && ok();

        // Same-process OS-selected source must match before any TCP bind/connect.
        ensure!(active(), "trial revoked before bind/connect");
        check_source(probe)?;
        let stream = if self.server {
            let listener = TcpListener::bind((r.local, r.port))?;
            listener.set_nonblocking(true)?;
            if let Some(ready) = ready {
                ready();
            }
            loop {
                ensure!(active(), "listener revoked");
                match listener.accept() {
                    Ok((socket, _)) => {
                        // Windows may inherit the listener's nonblocking mode
                        // on accept; TLS handshake IO must be blocking with
                        // the socket timeouts set by the exchange.
                        socket.set_nonblocking(false)?;
                        break socket;
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(TICK)
                    }
                    Err(e) => return Err(e.into()),
                }
            }
        } else {
            let socket = Socket::new(Domain::IPV4, Type::STREAM, None)?;
            socket.bind(&SocketAddr::from((r.local, 0)).into())?;
            ensure!(active(), "connect revoked");
            socket.connect_timeout(
                &SocketAddr::from((r.peer, r.port)).into(),
                Duration::from_millis(400),
            )?;
            socket.into()
        };
        validate_connected(&stream, r, self.server)?;
        ensure!(active(), "trial revoked before exchange");
        // Re-check in the same process immediately before the TLS exchange.
        check_source(probe)?;
        let proof = exchange(
            stream,
            identity,
            self.peer_pin,
            self.session,
            self.server,
            &active,
        )?;
        ensure!(active(), "trial revoked after exchange");
        // And again after the exchange, before reporting success.
        check_source(probe)?;
        ensure!(ok(), "lease revoked after exchange");
        Ok(proof)
    }
}

/// Also exercised by the USB-only harness. The proof covers synthetic bytes
/// in both directions. The supervisor must separately validate interface counters.
pub fn loopback_control(
    stream: TcpStream,
    identity: Identity,
    pin: [u8; 32],
    session: [u8; 16],
    server: bool,
) -> Result<[u8; 32]> {
    ensure!(
        stream.local_addr()?.ip().is_loopback() && stream.peer_addr()?.ip().is_loopback(),
        "loopback required"
    );
    exchange(stream, identity, pin, session, server, || true)
}
fn exchange(
    stream: TcpStream,
    identity: Identity,
    pin: [u8; 32],
    session: [u8; 16],
    server: bool,
    active: impl Fn() -> bool + Sync,
) -> Result<[u8; 32]> {
    let deadline = Instant::now() + LIMIT;
    let valid = || Instant::now() < deadline && active();
    ensure!(
        valid() && session != [0; 16] && identity.fingerprint() != pin,
        "invalid lease"
    );
    stream.set_read_timeout(Some(Duration::from_millis(300)))?;
    stream.set_write_timeout(Some(Duration::from_millis(300)))?;
    let stop = stream.try_clone()?;
    std::thread::scope(|scope| {
        let (tx, rx) = mpsc::channel::<()>();
        let watchdog = scope.spawn(|| {
            let rx = rx;
            while matches!(rx.recv_timeout(TICK), Err(mpsc::RecvTimeoutError::Timeout)) {
                if !valid() {
                    let _ = stop.shutdown(Shutdown::Both);
                    return false;
                }
            }
            true
        });
        let result = (|| -> Result<_> {
            let mut tls = if server {
                accept(stream, identity, pin)?
            } else {
                connect(stream, identity, pin)?
            };
            let mut hash = Sha256::new();
            hash.update(b"FastShare diagnostic v1");
            hash.update(session);
            for from_server in [false, true] {
                ensure!(valid(), "lease expired");
                let label = if from_server {
                    "android_to_windows"
                } else {
                    "windows_to_android"
                };
                let seed = Sha256::digest(format!("{}:{label}", hex::encode(session)));
                let expected = seed.repeat(EACH / 32);
                if server == from_server {
                    tls.write_all(&expected)?;
                    tls.flush()?;
                } else {
                    let mut received = vec![0; EACH];
                    tls.read_exact(&mut received)?;
                    ensure!(received == expected, "session or payload mismatch");
                }
                hash.update(&expected);
            }
            let proof: [u8; 32] = hash.finalize().into();
            ensure!(valid(), "lease revoked");
            tls.write_all(&proof)?;
            tls.flush()?;
            let mut other = [0; 32];
            tls.read_exact(&mut other)?;
            ensure!(proof == other && valid(), "proof failed");
            Ok(proof)
        })();
        drop(tx);
        ensure!(
            watchdog.join().unwrap_or(false) && valid(),
            "supervisor stopped"
        );
        result
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    fn baseline() -> Observation {
        Observation {
            route: trial().route,
            session: trial().session,
            oldest: Instant::now() - Duration::from_millis(60),
            android_sequence: 1,
            windows_sequence: 1,
            station_and_internet_preserved: true,
            vpn_and_default_routes_unchanged: true,
            both_active_and_approved: true,
            both_members_and_on_link: true,
            thermal_and_cellular_ok: true,
        }
    }
    #[test]
    fn both_monitors_must_advance_and_budget_is_single_use() {
        let old = baseline();
        let lease = Lease::new(old, |_, n| n == 131072).unwrap();
        let next = Observation {
            oldest: Instant::now(),
            android_sequence: 2,
            windows_sequence: 2,
            ..old
        };
        assert!(lease.renew(next));
        assert!(lease.reserve_pair(old.session, EACH));
        assert!(!lease.reserve_pair(old.session, EACH));
        assert!(!lease.renew(Observation {
            android_sequence: 3,
            oldest: Instant::now(),
            ..next
        }));
        assert!(!lease.current(old.route, old.session));
    }
    #[test]
    fn cannot_revive_a_failed_lease() {
        let old = baseline();
        let next = Observation {
            oldest: Instant::now(),
            android_sequence: 2,
            windows_sequence: 2,
            ..old
        };
        for bad in [
            Observation {
                oldest: Instant::now() - Duration::from_millis(501),
                ..next
            },
            Observation {
                vpn_and_default_routes_unchanged: false,
                ..next
            },
            Observation {
                station_and_internet_preserved: false,
                ..next
            },
            Observation {
                both_active_and_approved: false,
                ..next
            },
            Observation {
                both_members_and_on_link: false,
                ..next
            },
            Observation {
                thermal_and_cellular_ok: false,
                ..next
            },
            Observation {
                session: [9; 16],
                ..next
            },
            Observation {
                route: Route {
                    port: 1111,
                    ..next.route
                },
                ..next
            },
        ] {
            let lease = Lease::new(old, |_, _| true).unwrap();
            assert!(!lease.renew(bad));
            assert!(!lease.renew(next));
            assert!(!lease.reserve_pair(old.session, EACH));
        }
    }
    struct Gate(bool, AtomicUsize);
    impl Supervisor for Gate {
        fn current(&self, _: Route, _: [u8; 16]) -> bool {
            self.0
        }
        fn reserve_pair(&self, _: [u8; 16], each: usize) -> bool {
            self.1.fetch_add(2 * each, Ordering::SeqCst);
            false
        }
    }
    fn trial() -> Trial {
        Trial {
            route: Route {
                local: Ipv4Addr::new(192, 168, 49, 1),
                peer: Ipv4Addr::new(192, 168, 49, 2),
                port: 4567,
            },
            session: [4; 16],
            peer_pin: [5; 32],
            server: true,
        }
    }
    #[test]
    fn denies_before_network_io() {
        for allowed in [false, true] {
            let gate = Gate(allowed, AtomicUsize::new(0));
            assert!(trial()
                .run_guarded(Identity::generate().unwrap(), &gate)
                .is_err());
            assert_eq!(
                gate.1.load(Ordering::SeqCst),
                if allowed { 2 * EACH } else { 0 }
            );
        }
    }
    fn pair() -> (TcpStream, TcpStream) {
        let l = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let client = TcpStream::connect(l.local_addr().unwrap()).unwrap();
        (l.accept().unwrap().0, client)
    }
    #[test]
    fn revocation_interrupts_stalled_handshake() {
        let (s, _peer) = pair();
        let id = Identity::generate().unwrap();
        let start = Instant::now();
        assert!(exchange(s, id, [1; 32], [2; 16], true, || start.elapsed()
            < Duration::from_millis(100))
        .is_err());
        assert!(start.elapsed() < Duration::from_secs(2));
    }
    #[test]
    fn both_pins_and_session_must_match() {
        for case in 0..4 {
            let (s, c) = pair();
            let a = Identity::generate().unwrap();
            let b = Identity::generate().unwrap();
            let ap = if case == 1 { [1; 32] } else { a.fingerprint() };
            let bp = if case == 2 { [2; 32] } else { b.fingerprint() };
            let t = std::thread::spawn(move || exchange(s, a, bp, [1; 16], true, || true));
            let x = exchange(
                c,
                b,
                ap,
                if case == 3 { [3; 16] } else { [1; 16] },
                false,
                || true,
            );
            let y = t.join().unwrap();
            if case == 0 {
                assert_eq!(x.unwrap(), y.unwrap());
            } else {
                assert!(x.is_err() && y.is_err());
            }
        }
    }

    fn loopback_serial() -> std::sync::MutexGuard<'static, ()> {
        LOOPBACK_TEST_LOCK
            .lock()
            .unwrap_or_else(|error| error.into_inner())
    }

    fn loopback_route(port: u16) -> Route {
        Route {
            local: Ipv4Addr::LOCALHOST,
            peer: Ipv4Addr::LOCALHOST,
            port,
        }
    }

    fn loopback_observation(route: Route, session: [u8; 16]) -> Observation {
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

    #[test]
    fn os_selected_source_uses_loopback_without_packets_or_port_zero() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        assert_eq!(
            os_selected_ipv4_source(SocketAddrV4::new(Ipv4Addr::LOCALHOST, port)).unwrap(),
            Ipv4Addr::LOCALHOST
        );
        drop(listener);
        // No UDP listener exists; UDP connect only asks the OS for a route.
        assert_eq!(
            os_selected_ipv4_source(SocketAddrV4::new(Ipv4Addr::LOCALHOST, port)).unwrap(),
            Ipv4Addr::LOCALHOST
        );
        assert!(os_selected_ipv4_source(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)).is_err());
    }

    #[test]
    fn observation_freshness_uses_local_monotonic_boundary() {
        let route = loopback_route(1234);
        let observation = loopback_observation(route, [1; 16]);
        let now = Instant::now();
        let at_limit = Observation {
            oldest: now - OBSERVATION_MAX_AGE,
            ..observation
        };
        let fresh = Observation {
            oldest: now - (OBSERVATION_MAX_AGE - Duration::from_millis(1)),
            ..observation
        };
        let future = Observation {
            oldest: now + Duration::from_millis(1),
            ..observation
        };
        assert!(!at_limit.is_fresh_at(now));
        assert!(fresh.is_fresh_at(now));
        assert!(!future.is_fresh_at(now));
    }

    #[test]
    fn observation_requires_both_active_and_approved() {
        let observation = loopback_observation(loopback_route(1234), [1; 16]);
        assert!(observation.is_fresh_at(Instant::now()));
        let unapproved = Observation {
            both_active_and_approved: false,
            ..observation
        };
        assert!(!unapproved.is_fresh_at(Instant::now()));
        assert!(Lease::new(unapproved, |_, _| true).is_err());
    }

    #[test]
    fn loopback_trial_probes_os_source_before_bind_and_before_after_exchange() {
        let _serial = loopback_serial();
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);
        let route = loopback_route(port);
        let session = [7; 16];
        let server_id = Identity::generate().unwrap();
        let client_id = Identity::generate().unwrap();
        let server_pin = server_id.fingerprint();
        let client_pin = client_id.fingerprint();
        let (ready_tx, ready_rx) = mpsc::channel::<()>();
        let server = std::thread::spawn(move || {
            let mut calls = 0usize;
            let mut probe = |route: &Route| -> Result<Ipv4Addr> {
                calls += 1;
                assert_eq!(route.peer, Ipv4Addr::LOCALHOST);
                Ok(route.local)
            };
            let lease = Lease::new(loopback_observation(route, session), |_, _| true).unwrap();
            let trial = Trial {
                route,
                session,
                peer_pin: client_pin,
                server: true,
            };
            let notify = || {
                let _ = ready_tx.send(());
            };
            let result =
                trial.run_loopback_with_probe_ready(server_id, &lease, &mut probe, Some(&notify));
            (result, calls)
        });
        ready_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("listener did not become ready");
        let mut calls = 0usize;
        let mut probe = |route: &Route| -> Result<Ipv4Addr> {
            calls += 1;
            assert_eq!(route.peer, Ipv4Addr::LOCALHOST);
            Ok(route.local)
        };
        let lease = Lease::new(loopback_observation(route, session), |_, _| true).unwrap();
        let trial = Trial {
            route,
            session,
            peer_pin: server_pin,
            server: false,
        };
        let client_result = trial.run_loopback_with_probe(client_id, &lease, &mut probe);
        let (server_result, server_calls) = server.join().unwrap();
        assert_eq!(calls, 3);
        assert_eq!(server_calls, 3);
        assert_eq!(client_result.unwrap(), server_result.unwrap());
    }

    #[test]
    fn mismatched_or_uncertain_os_source_is_rejected_before_tcp_bind() {
        let held = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = held.local_addr().unwrap().port();
        let route = loopback_route(port);
        let session = [8; 16];
        for uncertain in [false, true] {
            let mut calls = 0usize;
            let mut probe = |_route: &Route| -> Result<Ipv4Addr> {
                calls += 1;
                if uncertain {
                    Err(anyhow::anyhow!("probe unavailable"))
                } else {
                    Ok(Ipv4Addr::new(127, 0, 0, 2))
                }
            };
            let lease = Lease::new(loopback_observation(route, session), |_, _| true).unwrap();
            let trial = Trial {
                route,
                session,
                peer_pin: [9; 32],
                server: true,
            };
            let error = trial
                .run_loopback_with_probe(Identity::generate().unwrap(), &lease, &mut probe)
                .unwrap_err();
            let message = format!("{error:#}");
            assert_eq!(calls, 1);
            if uncertain {
                assert!(message.contains("probe unavailable"), "{message}");
            } else {
                assert!(message.contains("OS-selected source"), "{message}");
            }
            // The held listener still owns the port: TCP bind was never reached.
            assert!(
                TcpListener::bind((Ipv4Addr::LOCALHOST, port)).is_err(),
                "port was unexpectedly released"
            );
        }
    }

    #[test]
    fn os_source_is_rechecked_before_exchange_and_rejects_mismatch() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let route = loopback_route(port);
        let session = [9; 16];
        let dummy = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut byte = [0u8; 1];
            let _ = stream.read(&mut byte);
        });
        let mut calls = 0usize;
        let mut probe = |route: &Route| -> Result<Ipv4Addr> {
            calls += 1;
            Ok(if calls == 1 {
                route.local
            } else {
                Ipv4Addr::new(127, 0, 0, 2)
            })
        };
        let lease = Lease::new(loopback_observation(route, session), |_, _| true).unwrap();
        let trial = Trial {
            route,
            session,
            peer_pin: [9; 32],
            server: false,
        };
        let error = trial
            .run_loopback_with_probe(Identity::generate().unwrap(), &lease, &mut probe)
            .unwrap_err();
        assert_eq!(calls, 2);
        assert!(
            format!("{error:#}").contains("OS-selected source"),
            "{error:#}"
        );
        dummy.join().unwrap();
    }

    #[test]
    fn os_source_is_rechecked_after_exchange_and_rejects_mismatch() {
        let _serial = loopback_serial();
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);
        let route = loopback_route(port);
        let session = [10; 16];
        let server_id = Identity::generate().unwrap();
        let client_id = Identity::generate().unwrap();
        let server_pin = server_id.fingerprint();
        let client_pin = client_id.fingerprint();
        let (ready_tx, ready_rx) = mpsc::channel::<()>();
        let server = std::thread::spawn(move || {
            let mut probe = |route: &Route| -> Result<Ipv4Addr> { Ok(route.local) };
            let lease = Lease::new(loopback_observation(route, session), |_, _| true).unwrap();
            let trial = Trial {
                route,
                session,
                peer_pin: client_pin,
                server: true,
            };
            let notify = || {
                let _ = ready_tx.send(());
            };
            trial.run_loopback_with_probe_ready(server_id, &lease, &mut probe, Some(&notify))
        });
        ready_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("listener did not become ready");
        let mut calls = 0usize;
        let mut probe = |route: &Route| -> Result<Ipv4Addr> {
            calls += 1;
            Ok(if calls == 3 {
                Ipv4Addr::new(127, 0, 0, 2)
            } else {
                route.local
            })
        };
        let lease = Lease::new(loopback_observation(route, session), |_, _| true).unwrap();
        let trial = Trial {
            route,
            session,
            peer_pin: server_pin,
            server: false,
        };
        let error = trial
            .run_loopback_with_probe(client_id, &lease, &mut probe)
            .unwrap_err();
        assert_eq!(calls, 3);
        assert!(
            format!("{error:#}").contains("OS-selected source"),
            "{error:#}"
        );
        // Exchange itself succeeded on the server before the client rejected
        // the post-exchange OS source mismatch.
        assert!(server.join().unwrap().is_ok());
    }

    #[test]
    fn production_trial_rejects_loopback_before_os_probe() {
        let route = loopback_route(5555);
        let session = [11; 16];
        let mut calls = 0usize;
        let mut probe = |_route: &Route| -> Result<Ipv4Addr> {
            calls += 1;
            Ok(Ipv4Addr::LOCALHOST)
        };
        let lease = Lease::new(loopback_observation(route, session), |_, _| true).unwrap();
        let trial = Trial {
            route,
            session,
            peer_pin: [9; 32],
            server: true,
        };
        let error = trial
            .run_with(
                Identity::generate().unwrap(),
                &lease,
                false,
                &mut probe,
                None,
            )
            .unwrap_err();
        assert_eq!(calls, 0);
        assert!(format!("{error:#}").contains("invalid route"));
    }
}

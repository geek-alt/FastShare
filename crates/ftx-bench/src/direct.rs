//! One-shot diagnostic lane. Neither socket addresses nor TLS prove P2P membership.
//! The caller owns radio lifecycle, continuously collected evidence and the
//! durable aggregate budget. No DNS, default-network retry or network binding API.
use anyhow::{ensure, Result};
use ftx_transport::{accept, connect, Identity};
use sha2::{Digest, Sha256};
use socket2::{Domain, Socket, Type};
use std::io::{Read, Write};
use std::net::{Ipv4Addr, Shutdown, SocketAddr, TcpListener, TcpStream};
use std::sync::mpsc;
use std::time::{Duration, Instant};

pub const EACH: usize = 65536;
const LIMIT: Duration = Duration::from_secs(5);
const TICK: Duration = Duration::from_millis(20);

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Route {
    pub local: Ipv4Addr,
    pub peer: Ipv4Addr,
    pub port: u16,
}

/// A nonblocking snapshot of both preservation guards, interface membership,
/// socket route and session ownership. Unknown, stale or revoked means false.
trait Supervisor: Sync {
    fn current(&self, route: Route, session: [u8; 16]) -> bool;
    /// Atomically debit both directions against the same configuration ledger.
    /// No refunds on failed handshakes, retries or cancellation.
    fn reserve_pair(&self, session: [u8; 16], each: usize) -> bool;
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
    pub both_foreground_and_approved: bool,
    pub both_members_and_on_link: bool,
    pub thermal_and_cellular_ok: bool,
}

impl Observation {
    fn valid(self, now: Instant) -> bool {
        now.checked_duration_since(self.oldest)
            .is_some_and(|age| age < Duration::from_millis(500))
            && self.android_sequence > 0
            && self.windows_sequence > 0
            && self.station_and_internet_preserved
            && self.vpn_and_default_routes_unchanged
            && self.both_foreground_and_approved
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
}
pub struct Trial {
    pub route: Route,
    pub session: [u8; 16],
    pub peer_pin: [u8; 32],
    pub server: bool,
}

impl Trial {
    pub fn run<F: FnOnce([u8; 16], usize) -> bool + Send>(
        self,
        identity: Identity,
        guard: &Lease<F>,
    ) -> Result<[u8; 32]> {
        self.run_guarded(identity, guard)
    }
    fn run_guarded(self, identity: Identity, guard: &dyn Supervisor) -> Result<[u8; 32]> {
        let r = self.route;
        ensure!(
            r.local.is_private() && r.peer.is_private() && r.local != r.peer && r.port != 0,
            "invalid route"
        );
        ensure!(
            self.session != [0; 16] && self.peer_pin != identity.fingerprint(),
            "invalid session"
        );
        let ok = || guard.current(r, self.session);
        ensure!(
            ok() && guard.reserve_pair(self.session, EACH) && ok(),
            "guard or budget denied"
        );
        let until = Instant::now() + LIMIT;
        let active = || Instant::now() < until && ok();
        let stream = if self.server {
            let listener = TcpListener::bind((r.local, r.port))?;
            listener.set_nonblocking(true)?;
            loop {
                ensure!(active(), "listener revoked");
                match listener.accept() {
                    Ok((socket, _)) => break socket,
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
        ensure!(
            stream.local_addr()?.ip() == r.local && stream.peer_addr()?.ip() == r.peer,
            "endpoint changed"
        );
        exchange(
            stream,
            identity,
            self.peer_pin,
            self.session,
            self.server,
            active,
        )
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
            both_foreground_and_approved: true,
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
                both_foreground_and_approved: false,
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
}

//! Detect local interface changes during a transfer and abort the attempt so
//! the retry loop can re-discover the receiver and resume from the journal.

use std::collections::BTreeSet;
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::Duration;

type Snapshot = BTreeSet<(String, IpAddr)>;

fn snapshot() -> Snapshot {
    let mut set = Snapshot::new();
    if let Ok(interfaces) = if_addrs::get_if_addrs() {
        for interface in interfaces {
            let ip = match interface.addr {
                if_addrs::IfAddr::V4(address) => IpAddr::V4(address.ip),
                if_addrs::IfAddr::V6(address) => IpAddr::V6(address.ip),
            };
            set.insert((interface.name, ip));
        }
    }
    set
}

/// A background watcher that reports interface changes or the loss of the
/// address a transfer is pinned to.
pub struct NetworkWatch {
    stop: Arc<AtomicBool>,
    fired: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl NetworkWatch {
    pub fn spawn<F>(expected: Option<IpAddr>, abort: F) -> Self
    where
        F: FnOnce() + Send + 'static,
    {
        Self::spawn_with_interval(expected, Duration::from_secs(1), abort)
    }

    pub fn spawn_with_interval<F>(expected: Option<IpAddr>, interval: Duration, abort: F) -> Self
    where
        F: FnOnce() + Send + 'static,
    {
        Self::spawn_with_probe(expected, interval, || true, abort)
    }

    /// Like `spawn_with_interval`, but also polls an extra route predicate.
    /// Returning `false` from `probe` aborts conservatively just like an
    /// interface change or loss of the pinned address.
    pub fn spawn_with_probe<F, P>(
        expected: Option<IpAddr>,
        interval: Duration,
        mut probe: P,
        abort: F,
    ) -> Self
    where
        F: FnOnce() + Send + 'static,
        P: FnMut() -> bool + Send + 'static,
    {
        let stop = Arc::new(AtomicBool::new(false));
        let fired = Arc::new(AtomicBool::new(false));
        let thread_stop = Arc::clone(&stop);
        let thread_fired = Arc::clone(&fired);
        let handle = thread::spawn(move || {
            let initial = snapshot();
            let mut route_ok = probe();
            let mut abort = Some(abort);
            loop {
                if thread_stop.load(Ordering::Relaxed) {
                    break;
                }
                if !route_ok {
                    thread_fired.store(true, Ordering::Relaxed);
                    if let Some(abort) = abort.take() {
                        abort();
                    }
                    break;
                }
                thread::sleep(interval);
                if thread_stop.load(Ordering::Relaxed) {
                    break;
                }
                let current = snapshot();
                let changed = current != initial;
                let address_lost = expected
                    .map(|ip| !current.iter().any(|(_, candidate)| *candidate == ip))
                    .unwrap_or(false);
                route_ok = probe();
                if changed || address_lost || !route_ok {
                    thread_fired.store(true, Ordering::Relaxed);
                    if let Some(abort) = abort.take() {
                        abort();
                    }
                    break;
                }
            }
        });
        Self {
            stop,
            fired,
            handle: Some(handle),
        }
    }

    /// Whether a change has already been reported.
    #[cfg(test)]
    pub fn fired(&self) -> bool {
        self.fired.load(Ordering::Relaxed)
    }

    /// Stop watching and report whether a change was detected.
    pub fn finish(mut self) -> bool {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
        self.fired.load(Ordering::Relaxed)
    }
}

impl Drop for NetworkWatch {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::{Shutdown, TcpListener, TcpStream};

    #[test]
    fn missing_pinned_address_fires() {
        let watch = NetworkWatch::spawn_with_interval(
            Some("10.255.255.255".parse().unwrap()),
            Duration::from_millis(25),
            || {},
        );
        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        while !watch.fired() && std::time::Instant::now() < deadline {
            thread::sleep(Duration::from_millis(10));
        }
        assert!(watch.fired());
        assert!(watch.finish());
    }

    #[test]
    fn existing_address_does_not_fire() {
        let watch = NetworkWatch::spawn_with_interval(
            Some("127.0.0.1".parse().unwrap()),
            Duration::from_millis(25),
            || {},
        );
        assert!(!watch.finish());
    }

    #[test]
    fn abort_interrupts_a_blocked_transfer() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut buffer = [0u8; 4];
            stream.write_all(b"ping").unwrap();
            let _ = stream.read(&mut buffer);
        });
        let mut client = TcpStream::connect(address).unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let mut buffer = [0u8; 4];
        client.read_exact(&mut buffer).unwrap();

        let abort_handle = client.try_clone().unwrap();
        let watch = NetworkWatch::spawn_with_interval(
            Some("10.255.255.255".parse().unwrap()),
            Duration::from_millis(25),
            move || {
                let _ = abort_handle.shutdown(Shutdown::Both);
            },
        );
        let started = std::time::Instant::now();
        let mut rest = [0u8; 1];
        let _ = client.read(&mut rest);
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "abort did not interrupt the blocked read"
        );
        assert!(watch.finish());
        let _ = server.join();
    }

    #[test]
    fn failing_route_probe_fires() {
        let mut checks = 0u32;
        let watch = NetworkWatch::spawn_with_probe(
            Some("127.0.0.1".parse().unwrap()),
            Duration::from_millis(20),
            move || {
                checks += 1;
                checks > 2
            },
            || {},
        );
        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        while !watch.fired() && std::time::Instant::now() < deadline {
            thread::sleep(Duration::from_millis(10));
        }
        assert!(watch.fired(), "route probe change did not abort");
        assert!(watch.finish());
    }
}

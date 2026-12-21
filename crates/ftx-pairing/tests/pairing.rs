use std::net::{TcpListener, TcpStream};
use std::sync::{mpsc, Arc, Condvar, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use ftx_pairing::{
    fingerprint_hex, inviter, joiner, parse_fingerprint_hex, Invitation, PairingError,
    PairingOutcome, TrustStore,
};

fn identities() -> ([u8; 32], [u8; 32]) {
    ([0x11; 32], [0x22; 32])
}

#[test]
fn invitation_uri_round_trip() {
    let invitation = Invitation::new("192.168.1.20", 9450, [0xAB; 32], "My PC (office)");
    let uri = invitation.to_uri();
    assert!(uri.starts_with("ftx://pair?v=1&"));
    let parsed = Invitation::parse(&uri).unwrap();
    assert_eq!(parsed, invitation);
}

#[test]
fn rejects_malformed_or_expired_invitations() {
    assert!(Invitation::parse("https://example.com").is_err());
    let mut invitation = Invitation::new("10.0.0.2", 9000, [0x33; 32], "Phone");
    invitation.expires_at = 1;
    assert!(invitation.is_expired());
}

#[test]
fn pairs_with_matching_secret_and_derives_equal_sas() {
    let (inviter_fp, joiner_fp) = identities();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let invitation = Invitation::new(
        address.ip().to_string(),
        address.port(),
        inviter_fp,
        "Inviter",
    );

    let server_invitation = invitation.clone();
    let server = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        inviter(
            &mut stream,
            &server_invitation,
            inviter_fp,
            "Inviter",
            joiner_fp,
            |_| true,
        )
    });

    let mut stream = TcpStream::connect(address).unwrap();
    let joined = joiner(&mut stream, &invitation, joiner_fp, "Joiner", |_| true).unwrap();
    let hosted = server.join().unwrap().unwrap();

    assert_eq!(joined.sas, hosted.sas);
    assert_eq!(joined.sas.len(), 11);
    assert_eq!(joined.peer_fingerprint, inviter_fp);
    assert_eq!(hosted.peer_fingerprint, joiner_fp);
    assert_eq!(hosted.peer_name, "Joiner");
    assert_eq!(joined.peer_name, "Inviter");
}

#[test]
fn rejects_the_wrong_secret() {
    let (inviter_fp, joiner_fp) = identities();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let invitation = Invitation::new(
        address.ip().to_string(),
        address.port(),
        inviter_fp,
        "Inviter",
    );
    let mut wrong = invitation.clone();
    wrong.secret[0] ^= 0xFF;

    let server = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        inviter(
            &mut stream,
            &invitation,
            inviter_fp,
            "Inviter",
            joiner_fp,
            |_| true,
        )
    });

    let mut stream = TcpStream::connect(address).unwrap();
    let result = joiner(&mut stream, &wrong, joiner_fp, "Joiner", |_| true);
    assert!(matches!(result, Err(PairingError::Rejected(_))));
    assert!(matches!(
        server.join().unwrap(),
        Err(PairingError::InvalidProof)
    ));
}

#[test]
fn rejects_an_expired_invitation() {
    let (inviter_fp, joiner_fp) = identities();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let mut invitation = Invitation::new(
        address.ip().to_string(),
        address.port(),
        inviter_fp,
        "Inviter",
    );
    invitation.expires_at = 1;
    let server_invitation = invitation.clone();

    let server = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        inviter(
            &mut stream,
            &server_invitation,
            inviter_fp,
            "Inviter",
            joiner_fp,
            |_| true,
        )
    });

    let mut stream = TcpStream::connect(address).unwrap();
    let result = joiner(&mut stream, &invitation, joiner_fp, "Joiner", |_| true);
    assert!(matches!(result, Err(PairingError::Rejected(_))));
    assert!(matches!(server.join().unwrap(), Err(PairingError::Expired)));
}

/// Synchronization point shared by both confirmation callbacks. Each side
/// records its SAS and waits, with a hard timeout, until the other side has
/// also reached its callback. A flow that prompts the inviter before sending
/// the challenge can never reach both callbacks and fails the timeout instead
/// of hanging the test.
struct Rendezvous {
    state: Mutex<RendezvousState>,
    changed: Condvar,
}

#[derive(Default)]
struct RendezvousState {
    arrived: usize,
    sas: [Option<String>; 2],
}

impl Rendezvous {
    fn new() -> Self {
        Self {
            state: Mutex::new(RendezvousState::default()),
            changed: Condvar::new(),
        }
    }

    fn meet(&self, slot: usize, sas: &str, timeout: Duration) -> bool {
        let mut state = self.state.lock().unwrap();
        if state.sas[slot].is_some() {
            return false;
        }
        state.sas[slot] = Some(sas.to_owned());
        state.arrived += 1;
        self.changed.notify_all();
        let deadline = Instant::now() + timeout;
        while state.arrived < 2 {
            let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
                return false;
            };
            let (next, result) = self.changed.wait_timeout(state, remaining).unwrap();
            state = next;
            if result.timed_out() && state.arrived < 2 {
                return false;
            }
        }
        true
    }

    fn sas(&self, slot: usize) -> Option<String> {
        self.state.lock().unwrap().sas[slot].clone()
    }
}

/// Run one loopback pairing with fixed callback decisions and bounded socket
/// and result waits so a protocol deadlock fails the test instead of hanging.
fn run_pairing(
    inviter_accept: bool,
    joiner_accept: bool,
) -> (
    Result<PairingOutcome, PairingError>,
    Result<PairingOutcome, PairingError>,
) {
    let (inviter_fp, joiner_fp) = identities();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let invitation = Invitation::new(
        address.ip().to_string(),
        address.port(),
        inviter_fp,
        "Inviter",
    );
    let (result_tx, result_rx) = mpsc::channel();
    let server_invitation = invitation.clone();
    let server = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        stream
            .set_write_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        let result = inviter(
            &mut stream,
            &server_invitation,
            inviter_fp,
            "Inviter",
            joiner_fp,
            |_| inviter_accept,
        );
        let _ = result_tx.send(result);
    });

    let mut stream = TcpStream::connect(address).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    stream
        .set_write_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let joined = joiner(&mut stream, &invitation, joiner_fp, "Joiner", |_| {
        joiner_accept
    });
    let hosted = result_rx
        .recv_timeout(Duration::from_secs(10))
        .expect("inviter did not finish before timeout");
    server.join().unwrap();
    (joined, hosted)
}

#[test]
fn both_users_see_and_confirm_the_same_sas_concurrently() {
    let (inviter_fp, joiner_fp) = identities();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let invitation = Invitation::new(
        address.ip().to_string(),
        address.port(),
        inviter_fp,
        "Inviter",
    );
    let rendezvous = Arc::new(Rendezvous::new());
    let server_sync = Arc::clone(&rendezvous);
    let (result_tx, result_rx) = mpsc::channel();
    let server_invitation = invitation.clone();
    let server = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        stream
            .set_write_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        let result = inviter(
            &mut stream,
            &server_invitation,
            inviter_fp,
            "Inviter",
            joiner_fp,
            |sas| server_sync.meet(0, sas, Duration::from_secs(2)),
        );
        let _ = result_tx.send(result);
    });

    let mut stream = TcpStream::connect(address).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    stream
        .set_write_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let joined = joiner(&mut stream, &invitation, joiner_fp, "Joiner", |sas| {
        rendezvous.meet(1, sas, Duration::from_secs(2))
    })
    .expect("joiner should succeed once both confirmations run concurrently");
    let hosted = result_rx
        .recv_timeout(Duration::from_secs(10))
        .expect("inviter did not reach its confirmation callback before timeout")
        .expect("inviter should succeed once both confirmations run concurrently");
    server.join().unwrap();

    let inviter_sas = rendezvous.sas(0).expect("inviter callback SAS");
    let joiner_sas = rendezvous.sas(1).expect("joiner callback SAS");
    assert_eq!(inviter_sas, joiner_sas);
    assert_eq!(joined.sas, hosted.sas);
    assert_eq!(inviter_sas, joined.sas);
    assert_eq!(joined.peer_fingerprint, inviter_fp);
    assert_eq!(hosted.peer_fingerprint, joiner_fp);
    assert_eq!(hosted.peer_name, "Joiner");
    assert_eq!(joined.peer_name, "Inviter");
}

#[test]
fn inviter_declining_aborts_even_when_joiner_accepts() {
    let (joined, hosted) = run_pairing(false, true);
    assert!(matches!(joined, Err(PairingError::SasMismatch)));
    assert!(matches!(hosted, Err(PairingError::SasMismatch)));
}

#[test]
fn joiner_declining_aborts_even_when_inviter_accepts() {
    let (joined, hosted) = run_pairing(true, false);
    assert!(matches!(joined, Err(PairingError::SasMismatch)));
    assert!(matches!(hosted, Err(PairingError::SasMismatch)));
}

#[test]
fn both_sides_declining_fails_closed() {
    let (joined, hosted) = run_pairing(false, false);
    assert!(matches!(joined, Err(PairingError::SasMismatch)));
    assert!(matches!(hosted, Err(PairingError::SasMismatch)));
}

#[test]
fn both_sides_accepting_succeeds() {
    let (joined, hosted) = run_pairing(true, true);
    let joined = joined.expect("joiner should succeed when both sides accept");
    let hosted = hosted.expect("inviter should succeed when both sides accept");
    assert_eq!(joined.sas, hosted.sas);
    assert_eq!(hosted.peer_fingerprint, [0x22; 32]);
    assert_eq!(joined.peer_fingerprint, [0x11; 32]);
}

#[test]
fn trust_store_round_trip() {
    let store = TrustStore::open_in_memory().unwrap();
    let fingerprint = [0x77; 32];
    assert!(store.get(fingerprint).unwrap().is_none());
    store.insert(fingerprint, "Laptop").unwrap();
    assert!(store.contains(fingerprint).unwrap());
    assert_eq!(store.get(fingerprint).unwrap().unwrap().name, "Laptop");
    store.insert(fingerprint, "Laptop 2").unwrap();
    assert_eq!(store.list().unwrap().len(), 1);
    assert_eq!(store.list().unwrap()[0].name, "Laptop 2");
    assert!(store.remove(fingerprint).unwrap());
    assert!(!store.remove(fingerprint).unwrap());
}

#[test]
fn fingerprint_txt_helpers() {
    let fingerprint = [0xAB; 32];
    let text = fingerprint_hex(fingerprint);
    assert_eq!(text.len(), 64);
    assert_eq!(parse_fingerprint_hex(&text), Some(fingerprint));
    assert_eq!(parse_fingerprint_hex("abcd"), None);
}

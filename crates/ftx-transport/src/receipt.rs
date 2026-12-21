//! Optional FTX/1 post-transfer proof. Both endpoints independently construct
//! the same manifest from verified outcomes. Only signatures cross the wire.
use super::*;
use anyhow::{ensure, Result};
use ftx_core::TransferOutcome;
use std::fmt::Write as _;
use std::path::PathBuf;
const ALPN: &[u8] = b"ftx/1+receipt1";
const LIMIT: u64 = 24 * 1024 * 1024;
const SCHEME: SignatureScheme = SignatureScheme::ECDSA_NISTP256_SHA256;

fn protocols(id: &Identity) -> Vec<Vec<u8>> {
    let mut list = vec![b"ftx/1".to_vec()];
    if signer(id).is_ok() {
        list.insert(0, ALPN.to_vec());
    }
    list
}
fn signer(id: &Identity) -> Result<Box<dyn rustls::sign::Signer>> {
    provider()
        .key_provider
        .load_private_key(id.key.clone_key())?
        .choose_scheme(&[SCHEME])
        .ok_or_else(|| anyhow::anyhow!("unsupported receipt key"))
}

pub fn connect(
    socket: TcpStream,
    id: &Identity,
    pin: [u8; 32],
) -> Result<TlsStream, TransportError> {
    let mut config = client_rustls_config(id, pin)?;
    config.alpn_protocols = protocols(id);
    let conn = ClientConnection::new(Arc::new(config), ServerName::try_from("fastshare").unwrap())?;
    let mut stream = StreamOwned::new(conn, socket);
    stream.conn.complete_io(&mut stream.sock)?;
    check_peer(stream.conn.peer_certificates(), pin)?;
    Ok(TlsStream::Client(stream))
}

pub fn accept(
    socket: TcpStream,
    id: &Identity,
    pins: Vec<[u8; 32]>,
) -> Result<(TlsStream, [u8; 32]), TransportError> {
    if pins.is_empty() || pins.len() > 256 {
        return Err(TransportError::Certificate("invalid trust list".into()));
    }
    let verifier = PinnedClientCertVerifier {
        expected: pins.clone(),
        provider: provider(),
    };
    let mut config = ServerConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_client_cert_verifier(Arc::new(verifier))
        .with_single_cert(vec![id.cert.clone()], id.key.clone_key())?;
    config.alpn_protocols = protocols(id);
    let conn = ServerConnection::new(Arc::new(config))?;
    let mut stream = StreamOwned::new(conn, socket);
    stream.conn.complete_io(&mut stream.sock)?;
    let cert = stream
        .conn
        .peer_certificates()
        .and_then(|cs| cs.first())
        .ok_or(TransportError::MissingPeerCertificate)?;
    let pin = spki_fingerprint(cert)?;
    if !pins.contains(&pin) {
        return Err(TransportError::Certificate("untrusted sender".into()));
    }
    Ok((TlsStream::Server(stream), pin))
}

fn public(cert: &[u8]) -> Result<Vec<u8>> {
    let (rest, x) = x509_parser::parse_x509_certificate(cert)
        .map_err(|_| anyhow::anyhow!("bad certificate"))?;
    ensure!(rest.is_empty(), "trailing certificate data");
    let spki = x.public_key().raw;
    // DER SubjectPublicKeyInfo for an uncompressed P-256 point.
    ensure!(
        spki.len() == 91
            && spki.starts_with(&hex::decode(
                "3059301306072a8648ce3d020106082a8648ce3d03010703420004"
            )?),
        "expected P-256"
    );
    Ok(spki.to_vec())
}
fn check(cert: &[u8], msg: &[u8], sig: &[u8]) -> Result<()> {
    use ::aws_lc_rs::signature::{UnparsedPublicKey, ECDSA_P256_SHA256_ASN1};
    let spki = public(cert)?;
    UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, &spki[26..])
        .verify(msg, sig)
        .map_err(|_| anyhow::anyhow!("invalid receipt signature"))
}
fn signature(
    s: &mut TlsStream,
    id: &Identity,
    cert: &[u8],
    msg: &[u8],
    ours: bool,
) -> Result<Vec<u8>> {
    let sig = if ours {
        let v = signer(id)?.sign(msg)?;
        s.write_all(&(v.len() as u16).to_be_bytes())?;
        s.write_all(&v)?;
        s.flush()?;
        v
    } else {
        let mut len = [0; 2];
        s.read_exact(&mut len)?;
        let n = u16::from_be_bytes(len) as usize;
        ensure!((8..=80).contains(&n), "invalid signature size");
        let mut v = vec![0; n];
        s.read_exact(&mut v)?;
        v
    };
    check(cert, msg, &sig)?;
    Ok(sig)
}

pub fn finish(
    s: &mut TlsStream,
    id: &Identity,
    out: &TransferOutcome,
    dir: &Path,
) -> Result<Option<PathBuf>> {
    let (client, protocol, certs) = match &*s {
        TlsStream::Client(x) => (true, x.conn.alpn_protocol(), x.conn.peer_certificates()),
        TlsStream::Server(x) => (false, x.conn.alpn_protocol(), x.conn.peer_certificates()),
    };
    if protocol != Some(ALPN) || out.files.iter().any(|f| f.skipped) {
        return Ok(None);
    }
    let peer = certs
        .and_then(|c| c.first())
        .ok_or(TransportError::MissingPeerCertificate)?
        .to_vec();
    let (sender, receiver): (&[u8], &[u8]) = if client {
        (&id.cert, &peer)
    } else {
        (&peer, &id.cert)
    };
    let mut text = format!(
        "FastShare signed manifest v1\n{}\n{}\n{}\n{}\n",
        hex::encode(out.transfer_id),
        hex::encode(sender),
        hex::encode(receiver),
        s.exchange_label()
    );
    let mut files = out.files.iter().collect::<Vec<_>>();
    files.sort_by_key(|f| &f.path);
    for f in files {
        writeln!(
            text,
            "{} {} {}",
            hex::encode(f.path.as_bytes()),
            f.size,
            hex::encode(f.sha256)
        )?;
    }
    ensure!(text.len() + 512 < LIMIT as usize, "receipt too large");
    s.set_read_timeout(Some(Duration::from_secs(8)))?;
    s.set_write_timeout(Some(Duration::from_secs(8)))?;
    let sig = signature(s, id, sender, text.as_bytes(), client)?;
    writeln!(
        text,
        "sender {}\nFastShare verified completion v1",
        hex::encode(sig)
    )?;
    let ack = signature(s, id, receiver, text.as_bytes(), !client)?;
    writeln!(text, "receiver {}", hex::encode(ack))?;
    let folder = dir.join("receipts");
    fs::create_dir_all(&folder)?;
    let path = folder.join(format!(
        "{}.fsreceipt",
        hex::encode(Sha256::digest(text.as_bytes()))
    ));
    let mut f = fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(&path)?;
    f.write_all(text.as_bytes())?;
    f.sync_all()?;
    Ok(Some(path))
}

pub fn verify(path: &Path, sender_pin: [u8; 32], receiver_pin: [u8; 32]) -> Result<String> {
    let mut text = String::new();
    fs::File::open(path)?
        .take(LIMIT + 1)
        .read_to_string(&mut text)?;
    ensure!(
        text.len() <= LIMIT as usize && text.is_ascii() && !text.contains('\r'),
        "invalid receipt"
    );
    let (ack_msg, ack) = text
        .rsplit_once("receiver ")
        .context("missing receiver signature")?;
    let (manifest, sig) = ack_msg
        .rsplit_once("sender ")
        .context("missing sender signature")?;
    let sig = sig
        .strip_suffix("\nFastShare verified completion v1\n")
        .context("invalid acknowledgement")?;
    let mut lines = manifest
        .strip_suffix('\n')
        .context("invalid manifest")?
        .split('\n');
    ensure!(
        lines.next() == Some("FastShare signed manifest v1"),
        "unsupported receipt"
    );
    let tid = lines.next().context("missing id")?;
    ensure!(hex::decode(tid)?.len() == 16, "bad transfer id");
    let sender = hex::decode(lines.next().context("missing sender")?)?;
    let receiver = hex::decode(lines.next().context("missing receiver")?)?;
    ensure!(
        spki_fingerprint(&sender)? == sender_pin && spki_fingerprint(&receiver)? == receiver_pin,
        "unexpected device key"
    );
    check(&sender, manifest.as_bytes(), &hex::decode(sig)?)?;
    check(
        &receiver,
        ack_msg.as_bytes(),
        &hex::decode(ack.strip_suffix('\n').context("missing newline")?)?,
    )?;
    let exchange = lines.next().context("missing exchange")?;
    ensure!(
        matches!(exchange, "X25519MLKEM768" | "X25519" | "other"),
        "invalid exchange"
    );
    let mut report = format!("Verified transfer {tid} ({exchange})\n");
    let mut count = 0;
    for line in lines {
        let mut row = line.split(' ');
        let name = String::from_utf8(hex::decode(row.next().context("missing name")?)?)?;
        let size = row.next().context("missing size")?.parse::<u64>()?;
        let digest = row.next().context("missing digest")?;
        ensure!(
            hex::decode(digest)?.len() == 32 && row.next().is_none(),
            "bad digest"
        );
        writeln!(report, "{digest} {size} {name:?}")?;
        count += 1;
    }
    ensure!((1..=10000).contains(&count), "bad file count");
    Ok(report)
}
use anyhow::Context;

// Default production identities use ECDSA P-256. A peer with an unsupported
// signing algorithm negotiates plain FTX/1 and does not issue proofs.
#[cfg(all(test, not(feature = "pq-identity")))]
mod tests {
    use super::*;
    use std::{net::TcpListener, thread};

    #[test]
    fn both_devices_must_sign_the_same_files() {
        let a = Identity::generate().unwrap();
        let b = Identity::generate().unwrap();
        let ap = a.fingerprint();
        let bp = b.fingerprint();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let out = TransferOutcome {
            transfer_id: [8; 16],
            committed_bytes: 3,
            files: vec![ftx_core::FileOutcome {
                path: "Folder/test.txt".into(),
                committed_path: "Folder/test (1).txt".into(),
                size: 3,
                sha256: Sha256::digest(b"abc").into(),
                skipped: false,
            }],
        };
        let remote = out.clone();
        let dest = dir.path().join("b");
        let server = thread::spawn(move || {
            let (mut s, peer) =
                accept(listener.accept().unwrap().0, &b, vec![[1; 32], ap]).unwrap();
            assert_eq!(peer, ap);
            finish(&mut s, &b, &remote, &dest).unwrap().unwrap()
        });
        let mut s = connect(TcpStream::connect(addr).unwrap(), &a, bp).unwrap();
        let p = finish(&mut s, &a, &out, dir.path()).unwrap().unwrap();
        let text = fs::read_to_string(&p).unwrap();
        assert_eq!(text, fs::read_to_string(server.join().unwrap()).unwrap());
        assert!(verify(&p, ap, bp).unwrap().contains("Folder/test.txt"));
        assert!(verify(&p, bp, ap).is_err());
        for changed in [
            text.replace(" 3 ", " 4 "),
            text.replace("sender ", "sender 00"),
            text.replace("receiver ", "receiver 00"),
            format!("{text}extra"),
        ] {
            fs::write(&p, changed).unwrap();
            assert!(verify(&p, ap, bp).is_err());
        }
    }

    #[test]
    fn unknown_device_fails_tls_before_consent() {
        let a = Identity::generate().unwrap();
        let b = Identity::generate().unwrap();
        let bp = b.fingerprint();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            accept(listener.accept().unwrap().0, &b, vec![[1; 32], [2; 32]]).is_err()
        });
        let _ = connect(TcpStream::connect(addr).unwrap(), &a, bp);
        assert!(server.join().unwrap());
    }
    #[test]
    fn legacy_peer_does_not_exchange_receipt_bytes() {
        let a = Identity::generate().unwrap();
        let b = Identity::generate().unwrap();
        let ap = a.fingerprint();
        let bp = b.fingerprint();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let mut s = crate::accept(listener.accept().unwrap().0, b, ap).unwrap();
            let mut data = [0; 3];
            s.read_exact(&mut data).unwrap();
            assert_eq!(&data, b"ftx");
        });
        let mut s = connect(TcpStream::connect(addr).unwrap(), &a, bp).unwrap();
        if let TlsStream::Client(c) = &s {
            assert_eq!(c.conn.alpn_protocol(), Some(&b"ftx/1"[..]));
        }
        s.write_all(b"ftx").unwrap();
        server.join().unwrap();
    }
}

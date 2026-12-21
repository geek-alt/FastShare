use std::io::{Read, Write};
use std::net::SocketAddr;
use std::thread;

use ftx_quic::{connect, QuicListener};
use ftx_transport::Identity;

#[test]
fn quic_roundtrip_with_pins() {
    let server_identity = Identity::generate().unwrap();
    let client_identity = Identity::generate().unwrap();
    let server_fp = server_identity.fingerprint();
    let client_fp = client_identity.fingerprint();

    let listener =
        QuicListener::bind("127.0.0.1:0".parse().unwrap(), &server_identity, client_fp).unwrap();
    let address = listener.local_addr().unwrap();
    let server = thread::spawn(move || {
        let mut stream = listener.accept().unwrap();
        let mut request = [0u8; 4];
        stream.read_exact(&mut request).unwrap();
        assert_eq!(&request, b"ping");
        stream.write_all(b"pong").unwrap();
        stream.flush().unwrap();
        stream.finish().unwrap();
    });

    let mut stream = connect(
        address,
        "127.0.0.1:0".parse().unwrap(),
        &client_identity,
        server_fp,
    )
    .unwrap();
    stream.write_all(b"ping").unwrap();
    stream.flush().unwrap();
    let mut response = [0u8; 4];
    stream.read_exact(&mut response).unwrap();
    assert_eq!(&response, b"pong");
    server.join().unwrap();
}

#[test]
fn quic_wrong_pin_is_rejected() {
    let server_identity = Identity::generate().unwrap();
    let client_identity = Identity::generate().unwrap();
    let client_fp = client_identity.fingerprint();
    let listener =
        QuicListener::bind("127.0.0.1:0".parse().unwrap(), &server_identity, client_fp).unwrap();
    let _address: SocketAddr = listener.local_addr().unwrap();
    // Drop the listener without accepting; the client below uses a deliberately
    // wrong pin against a fresh endpoint.
    drop(listener);
    let empty_listener =
        QuicListener::bind("127.0.0.1:0".parse().unwrap(), &server_identity, client_fp).unwrap();
    let address = empty_listener.local_addr().unwrap();
    let server = thread::spawn(move || {
        let _ = empty_listener.accept();
    });
    let result = connect(
        address,
        "127.0.0.1:0".parse().unwrap(),
        &client_identity,
        [0u8; 32],
    );
    assert!(result.is_err(), "client accepted the wrong pin");
    let _ = server.join();
}

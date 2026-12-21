use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::thread;

use ftx_transport::{accept, connect, Identity};

#[test]
fn tls_handshake_with_mutual_pins() {
    let server_identity = Identity::generate().unwrap();
    let client_identity = Identity::generate().unwrap();
    let server_fp = server_identity.fingerprint();
    let client_fp = client_identity.fingerprint();

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let server = thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        let mut stream = accept(stream, server_identity, client_fp).unwrap();
        let mut request = [0u8; 4];
        stream.read_exact(&mut request).unwrap();
        assert_eq!(&request, b"ping");
        stream.write_all(b"pong").unwrap();
        stream.flush().unwrap();
    });

    let stream = TcpStream::connect(address).unwrap();
    let mut stream = connect(stream, client_identity, server_fp).unwrap();
    stream.write_all(b"ping").unwrap();
    stream.flush().unwrap();
    let mut response = [0u8; 4];
    stream.read_exact(&mut response).unwrap();
    assert_eq!(&response, b"pong");
    server.join().unwrap();
}

#[test]
fn wrong_pin_is_rejected() {
    let server_identity = Identity::generate().unwrap();
    let client_identity = Identity::generate().unwrap();
    let server_fp = server_identity.fingerprint();
    let client_fp = client_identity.fingerprint();

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let server = thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        let _ = accept(stream, server_identity, client_fp);
    });

    let stream = TcpStream::connect(address).unwrap();
    let result = connect(stream, client_identity, [0u8; 32]);
    assert!(result.is_err(), "client accepted the wrong pin");
    let _ = server.join();
    let _ = server_fp;
}

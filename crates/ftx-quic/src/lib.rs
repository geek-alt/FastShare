//! QUIC v1 direct transport (Quinn + TLS 1.3 with SPKI pinning).

use std::io::{self, Read, Write};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use ftx_transport::{client_rustls_config, server_rustls_config, Identity};
use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use quinn::{Connection, Endpoint, RecvStream, SendStream};
use tokio::runtime::Runtime;

#[derive(Debug, thiserror::Error)]
pub enum QuicError {
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
    #[error("transport error: {0}")]
    Transport(#[from] ftx_transport::TransportError),
    #[error("QUIC config error: {0}")]
    Config(String),
    #[error("QUIC connect error: {0}")]
    Connect(#[from] quinn::ConnectError),
    #[error("QUIC connection error: {0}")]
    Connection(#[from] quinn::ConnectionError),
    #[error("QUIC write error: {0}")]
    Write(#[from] quinn::WriteError),
    #[error("QUIC read error: {0}")]
    Read(#[from] quinn::ReadError),
    #[error("QUIC endpoint closed")]
    EndpointClosed,
}

/// A bound QUIC listener. Keep it alive until `accept` is called.
pub struct QuicListener {
    runtime: Runtime,
    endpoint: Endpoint,
}

impl QuicListener {
    pub fn bind(
        address: SocketAddr,
        identity: &Identity,
        peer_fingerprint: [u8; 32],
    ) -> Result<Self, QuicError> {
        let rustls_config = server_rustls_config(identity, peer_fingerprint)?;
        let quic_config = QuicServerConfig::try_from(rustls_config)
            .map_err(|error| QuicError::Config(error.to_string()))?;
        let server_config = quinn::ServerConfig::with_crypto(Arc::new(quic_config));
        let runtime = runtime()?;
        let _guard = runtime.enter();
        let endpoint = Endpoint::server(server_config, address)?;
        Ok(Self { runtime, endpoint })
    }

    pub fn local_addr(&self) -> Result<SocketAddr, QuicError> {
        Ok(self.endpoint.local_addr()?)
    }

    pub fn accept(self) -> Result<QuicStream, QuicError> {
        let Self { runtime, endpoint } = self;
        let incoming = runtime
            .block_on(endpoint.accept())
            .ok_or(QuicError::EndpointClosed)?;
        let connecting = {
            let _guard = runtime.enter();
            incoming.accept()?
        };
        let connection = runtime.block_on(connecting)?;
        let (send, recv) = runtime.block_on(connection.accept_bi())?;
        Ok(QuicStream {
            send,
            recv,
            connection,
            _endpoint: endpoint,
            runtime,
        })
    }
}

/// Connect a QUIC client to a peer.
pub fn connect(
    address: SocketAddr,
    local_address: SocketAddr,
    identity: &Identity,
    peer_fingerprint: [u8; 32],
) -> Result<QuicStream, QuicError> {
    let rustls_config = client_rustls_config(identity, peer_fingerprint)?;
    let quic_config = QuicClientConfig::try_from(rustls_config)
        .map_err(|error| QuicError::Config(error.to_string()))?;
    let client_config = quinn::ClientConfig::new(Arc::new(quic_config));
    let runtime = runtime()?;
    let _guard = runtime.enter();
    let mut endpoint = Endpoint::client(local_address)?;
    endpoint.set_default_client_config(client_config);
    let connecting = {
        let _guard = runtime.enter();
        endpoint.connect(address, "fastshare")?
    };
    let connection = runtime.block_on(connecting)?;
    let (send, recv) = runtime.block_on(connection.open_bi())?;
    Ok(QuicStream {
        send,
        recv,
        connection,
        _endpoint: endpoint,
        runtime,
    })
}

pub struct QuicStream {
    send: SendStream,
    recv: RecvStream,
    connection: Connection,
    _endpoint: Endpoint,
    runtime: Runtime,
}

impl QuicStream {
    /// A cloneable handle that another thread can use to abort the connection.
    pub fn connection_handle(&self) -> Connection {
        self.connection.clone()
    }

    /// Signal end-of-stream and allow the final frames to drain.
    pub fn finish(&mut self) -> Result<(), QuicError> {
        self.send.finish().map_err(|_| QuicError::EndpointClosed)?;
        self.runtime.block_on(async {
            tokio::time::sleep(Duration::from_millis(100)).await;
        });
        Ok(())
    }
}

impl Read for QuicStream {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let result = self.runtime.block_on(self.recv.read(buffer));
        match result {
            Ok(Some(count)) => Ok(count),
            Ok(None) => Ok(0),
            Err(error) => Err(io::Error::other(error)),
        }
    }
}

impl Write for QuicStream {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        self.runtime
            .block_on(self.send.write_all(buffer))
            .map_err(io::Error::other)?;
        Ok(buffer.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn runtime() -> Result<Runtime, QuicError> {
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(QuicError::Io)
}

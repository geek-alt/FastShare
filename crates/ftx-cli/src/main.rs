fn native_session() -> bool {
    false
}
fn native_confirm(_: &str) -> bool {
    false
}
fn register_socket(_: &std::net::TcpStream) -> std::io::Result<()> {
    Ok(())
}
fn accept_sender(
    listener: &std::net::TcpListener,
) -> std::io::Result<(std::net::TcpStream, std::net::SocketAddr)> {
    listener.accept()
}

mod local_ip;
mod vpn;
mod watch;
include!("engine.rs");

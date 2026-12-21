//! In-process Windows TCP transfers. The worker thread owns the callback for
//! the duration of a blocking call. No global process input, output or env edits.
use std::collections::HashMap;
use std::sync::{LazyLock, Mutex};
type Callback = extern "C" fn(i32, *const u8, usize) -> i32;
struct Active {
    cancelled: bool,
    socket: Option<std::net::TcpStream>,
}
static ACTIVE: LazyLock<Mutex<HashMap<u64, Active>>> = LazyLock::new(Default::default);
thread_local! { static CURRENT:std::cell::Cell<Option<(u64,Callback)>>=const{std::cell::Cell::new(None)}; }
fn notify(kind: i32, line: &str) -> i32 {
    CURRENT.with(|state| {
        state
            .get()
            .map_or(0, |(_, cb)| cb(kind, line.as_ptr(), line.len()))
    })
}
macro_rules! println { ($($x:tt)*)=>{{notify(0,&format!($($x)*));}} }
macro_rules! eprintln { ($($x:tt)*)=>{{notify(1,&format!($($x)*));}} }
fn native_session() -> bool {
    true
}
fn native_confirm(line: &str) -> bool {
    notify(2, line) == 1
}
fn register_socket(socket: &std::net::TcpStream) -> std::io::Result<()> {
    let id = CURRENT.with(|s| s.get().unwrap().0);
    let mut map = ACTIVE.lock().unwrap();
    let state = map.get_mut(&id).unwrap();
    if state.cancelled {
        return Err(std::io::Error::other("cancelled"));
    }
    state.socket = Some(socket.try_clone()?);
    Ok(())
}
fn accept_sender(
    listener: &std::net::TcpListener,
) -> std::io::Result<(std::net::TcpStream, std::net::SocketAddr)> {
    listener.set_nonblocking(true)?;
    let id = CURRENT.with(|s| s.get().unwrap().0);
    loop {
        if ACTIVE.lock().unwrap()[&id].cancelled {
            return Err(std::io::Error::other("cancelled"));
        }
        match listener.accept() {
            Ok((s, a)) => {
                s.set_nonblocking(false)?;
                return Ok((s, a));
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                std::thread::sleep(std::time::Duration::from_millis(50))
            }
            Err(e) => return Err(e),
        }
    }
}

#[no_mangle]
pub extern "C" fn fs_cancel(id: u64) {
    if let Ok(mut map) = ACTIVE.lock() {
        if let Some(state) = map.get_mut(&id) {
            state.cancelled = true;
            if let Some(socket) = &state.socket {
                let _ = socket.shutdown(std::net::Shutdown::Both);
            }
        }
    }
}

/// # Safety
/// Caller provides a valid UTF-8 argument buffer for this synchronous call,
/// separated by NUL, with no trailing separator. Callback must not unwind.
#[no_mangle]
pub unsafe extern "C" fn fs_transfer_v1(
    id: u64,
    ptr: *const u8,
    len: usize,
    callback: Callback,
) -> i32 {
    if ptr.is_null() || len == 0 || len > 16 * 1024 * 1024 || CURRENT.with(|s| s.get().is_some()) {
        return -1;
    }
    {
        let Ok(mut map) = ACTIVE.lock() else {
            return -1;
        };
        if map.contains_key(&id) {
            return -1;
        }
        map.insert(
            id,
            Active {
                cancelled: false,
                socket: None,
            },
        );
    }
    CURRENT.with(|s| s.set(Some((id, callback))));
    let result = std::panic::catch_unwind(|| -> anyhow::Result<()> {
        anyhow::ensure!(notify(3, "") == 1, "cancelled before start");
        let text = std::str::from_utf8(unsafe { std::slice::from_raw_parts(ptr, len) })?;
        let command = Cli::try_parse_from(std::iter::once("ftx").chain(text.split('\0')))?;
        match &command.command {
            Command::Send {
                tls: true,
                quic: false,
                peer: Some(_),
                ..
            }
            | Command::Receive {
                tls: true,
                quic: false,
                peer: Some(_),
                confirm_offer: true,
                ..
            } => execute(command),
            _ => anyhow::bail!("only pinned TCP transfers are available in process"),
        }
    });
    let code = match result {
        Ok(Ok(())) => 0,
        Ok(Err(err)) => {
            notify(1, &format!("{err:#}"));
            1
        }
        Err(_) => {
            notify(1, "engine panic");
            -1
        }
    };
    CURRENT.with(|s| s.set(None));
    if let Ok(mut map) = ACTIVE.lock() {
        map.remove(&id);
    }
    code
}
use crate::{local_ip, vpn, watch};
include!("engine.rs");

//! Local counters only: the worker never reads or writes transfer bytes.
use std::io::Write;
use std::net::TcpStream;
use std::os::windows::io::AsRawSocket;
use std::path::Path;
use std::sync::mpsc;
use std::time::{Duration, Instant};
use windows_sys::Win32::Networking::WinSock::{TCP_INFO_v1, WSAIoctl, SIO_TCP_INFO};

fn sample(socket: &TcpStream) -> std::io::Result<TCP_INFO_v1> {
    let version = 1u32;
    let mut info = TCP_INFO_v1::default();
    let mut count = 0u32;
    let size = std::mem::size_of::<TCP_INFO_v1>() as u32;
    // SAFETY: socket and buffers live across this synchronous, non-overlapped ioctl.
    let rc = unsafe {
        WSAIoctl(
            socket.as_raw_socket() as usize,
            SIO_TCP_INFO,
            std::ptr::from_ref(&version).cast(),
            4,
            std::ptr::from_mut(&mut info).cast(),
            size,
            &mut count,
            std::ptr::null_mut(),
            None,
        )
    };
    if rc != 0 {
        return Err(std::io::Error::last_os_error());
    }
    if count != size {
        return Err(std::io::ErrorKind::InvalidData.into());
    }
    Ok(info)
}

pub struct Monitor(mpsc::Sender<()>, std::thread::JoinHandle<()>);

impl Monitor {
    pub fn start(socket: &TcpStream, path: &Path) -> Option<Self> {
        let socket = socket.try_clone().ok()?;
        let mut file = std::fs::File::create_new(path.with_extension("tcp.csv")).ok()?;
        let (stop, rx) = mpsc::channel();
        let thread = std::thread::Builder::new().name("direct-tcp".into()).spawn(move || {
            let start = Instant::now();
            let snd = socket2::SockRef::from(&socket).send_buffer_size().unwrap_or_default();
            if writeln!(file,"ms,rtt_us,min_rtt_us,in_flight,cwnd,send_window,bytes_out,retrans_bytes,rwin_limited,cwnd_limited,sender_limited,send_buffer").is_err() { return; }
            for _ in 0..18000 {
                match sample(&socket) {
                    Ok(i) => {
                        if writeln!(file,"{},{},{},{},{},{},{},{},{},{},{},{}", start.elapsed().as_millis(),
                            i.RttUs,i.MinRttUs,i.BytesInFlight,i.Cwnd,i.SndWnd,i.BytesOut,i.BytesRetrans,
                            i.SndLimTimeRwin,i.SndLimTimeCwnd,i.SndLimTimeSnd,snd).is_err() { break; }
                    }
                    Err(e) => { let _ = writeln!(file,"# TCP_INFO unavailable: {e}"); break; }
                }
                if !matches!(rx.recv_timeout(Duration::from_millis(200)), Err(mpsc::RecvTimeoutError::Timeout)) { break; }
            }
        }).ok()?;
        Some(Self(stop, thread))
    }
    pub fn finish(self) {
        let _ = self.0.send(());
        let _ = self.1.join();
    }
}

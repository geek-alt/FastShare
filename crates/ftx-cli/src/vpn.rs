//! Local route inspection and VPN-interface selection.
//!
//! `--vpn-only` must not merely guess from adapter names: it has to confirm
//! that the route the OS would use for the peer actually leaves through a VPN
//! interface. On Windows this uses `GetBestInterfaceEx` plus
//! `GetAdaptersAddresses`; other platforms fall back to name matching.

use std::io;
use std::net::IpAddr;

/// The local interface and source address selected for a destination.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalRoute {
    /// Adapter friendly name, for example `ProtonVPN` or `Wi-Fi`.
    pub interface: String,
    /// Source address the adapter would use for this destination.
    pub source: IpAddr,
}

/// Heuristic adapter-name check used for labeling and as a non-Windows fallback.
pub fn is_vpn_name(name: &str) -> bool {
    let name = name.to_lowercase();
    [
        "vpn",
        "wireguard",
        "tailscale",
        "zerotier",
        "proton",
        "tun",
        "tap",
        "wg",
    ]
    .iter()
    .any(|needle| name.contains(needle))
}

/// The route the operating system would use to reach `destination`.
pub fn route_to(destination: IpAddr) -> io::Result<LocalRoute> {
    platform_route_to(destination)
}

#[cfg(windows)]
fn platform_route_to(destination: IpAddr) -> io::Result<LocalRoute> {
    windows_route::route_to(destination)
}

#[cfg(not(windows))]
fn platform_route_to(destination: IpAddr) -> io::Result<LocalRoute> {
    let _ = destination;
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "route inspection is only implemented on Windows",
    ))
}

#[cfg(windows)]
mod windows_route {
    use std::ffi::OsString;
    use std::io;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use std::os::windows::ffi::OsStringExt;

    use windows_sys::Win32::Foundation::{ERROR_BUFFER_OVERFLOW, ERROR_SUCCESS};
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetAdaptersAddresses, GetBestInterfaceEx, GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_DNS_SERVER,
        GAA_FLAG_SKIP_MULTICAST, IP_ADAPTER_ADDRESSES_LH, IP_ADAPTER_UNICAST_ADDRESS_LH,
    };
    use windows_sys::Win32::Networking::WinSock::{
        AF_INET, AF_INET6, AF_UNSPEC, IN6_ADDR, IN6_ADDR_0, IN_ADDR, IN_ADDR_0, SOCKADDR,
        SOCKADDR_IN, SOCKADDR_IN6, SOCKADDR_IN6_0,
    };

    use super::LocalRoute;

    pub fn route_to(destination: IpAddr) -> io::Result<LocalRoute> {
        let index = best_interface(destination)?;
        let adapters = adapters()?;
        let adapter = find_adapter(&adapters, index).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotFound,
                format!("no adapter with interface index {index}"),
            )
        })?;
        let interface = wide_to_string(adapter.FriendlyName);
        let source = first_address(adapter, destination.is_ipv4()).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::AddrNotAvailable,
                format!("adapter {interface} has no address for {destination}"),
            )
        })?;
        Ok(LocalRoute { interface, source })
    }

    fn best_interface(destination: IpAddr) -> io::Result<u32> {
        let mut index = 0u32;
        let status = unsafe {
            match destination {
                IpAddr::V4(address) => {
                    let sockaddr = sockaddr_v4(address);
                    GetBestInterfaceEx(
                        &sockaddr as *const SOCKADDR_IN as *const SOCKADDR,
                        &mut index,
                    )
                }
                IpAddr::V6(address) => {
                    let sockaddr = sockaddr_v6(address);
                    GetBestInterfaceEx(
                        &sockaddr as *const SOCKADDR_IN6 as *const SOCKADDR,
                        &mut index,
                    )
                }
            }
        };
        if status != ERROR_SUCCESS {
            return Err(io::Error::from_raw_os_error(status as i32));
        }
        Ok(index)
    }

    fn sockaddr_v4(address: Ipv4Addr) -> SOCKADDR_IN {
        SOCKADDR_IN {
            sin_family: AF_INET,
            sin_port: 0,
            sin_addr: IN_ADDR {
                S_un: IN_ADDR_0 {
                    S_addr: u32::from_ne_bytes(address.octets()),
                },
            },
            sin_zero: [0; 8],
        }
    }

    fn sockaddr_v6(address: Ipv6Addr) -> SOCKADDR_IN6 {
        SOCKADDR_IN6 {
            sin6_family: AF_INET6,
            sin6_port: 0,
            sin6_flowinfo: 0,
            sin6_addr: IN6_ADDR {
                u: IN6_ADDR_0 {
                    Byte: address.octets(),
                },
            },
            Anonymous: SOCKADDR_IN6_0 { sin6_scope_id: 0 },
        }
    }

    struct Adapters(Vec<u64>);

    impl Adapters {
        fn first(&self) -> *mut IP_ADAPTER_ADDRESSES_LH {
            self.0.as_ptr() as *mut IP_ADAPTER_ADDRESSES_LH
        }
    }

    fn adapters() -> io::Result<Adapters> {
        let flags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER;
        let mut size = 16 * 1024u32;
        loop {
            let words = (size as usize).div_ceil(8);
            let mut buffer = vec![0u64; words];
            let status = unsafe {
                GetAdaptersAddresses(
                    AF_UNSPEC as u32,
                    flags,
                    std::ptr::null(),
                    buffer.as_mut_ptr() as *mut IP_ADAPTER_ADDRESSES_LH,
                    &mut size,
                )
            };
            match status {
                ERROR_SUCCESS => return Ok(Adapters(buffer)),
                ERROR_BUFFER_OVERFLOW => continue,
                other => return Err(io::Error::from_raw_os_error(other as i32)),
            }
        }
    }

    fn find_adapter(adapters: &Adapters, index: u32) -> Option<&IP_ADAPTER_ADDRESSES_LH> {
        let mut current = adapters.first();
        while !current.is_null() {
            let adapter = unsafe { &*current };
            let adapter_index = unsafe { adapter.Anonymous1.Anonymous.IfIndex };
            if adapter_index == index {
                return Some(adapter);
            }
            current = adapter.Next;
        }
        None
    }

    fn first_address(adapter: &IP_ADAPTER_ADDRESSES_LH, want_ipv4: bool) -> Option<IpAddr> {
        let mut current = adapter.FirstUnicastAddress as *const IP_ADAPTER_UNICAST_ADDRESS_LH;
        let mut fallback = None;
        while !current.is_null() {
            let entry = unsafe { &*current };
            if let Some(address) = sockaddr_ip(entry.Address.lpSockaddr) {
                let matches = address.is_ipv4() == want_ipv4;
                if matches && !address.is_unspecified() {
                    if !is_weak(&address) {
                        return Some(address);
                    }
                    fallback.get_or_insert(address);
                }
            }
            current = entry.Next;
        }
        fallback
    }

    fn is_weak(address: &IpAddr) -> bool {
        match address {
            IpAddr::V4(v4) => v4.is_link_local() || v4.is_loopback(),
            IpAddr::V6(v6) => v6.is_unicast_link_local() || v6.is_loopback(),
        }
    }

    fn sockaddr_ip(sockaddr: *const SOCKADDR) -> Option<IpAddr> {
        if sockaddr.is_null() {
            return None;
        }
        unsafe {
            match (*sockaddr).sa_family {
                AF_INET => {
                    let v4 = &*(sockaddr as *const SOCKADDR_IN);
                    Some(IpAddr::V4(Ipv4Addr::from(
                        v4.sin_addr.S_un.S_addr.to_ne_bytes(),
                    )))
                }
                AF_INET6 => {
                    let v6 = &*(sockaddr as *const SOCKADDR_IN6);
                    Some(IpAddr::V6(Ipv6Addr::from(v6.sin6_addr.u.Byte)))
                }
                _ => None,
            }
        }
    }

    fn wide_to_string(pointer: *const u16) -> String {
        if pointer.is_null() {
            return String::new();
        }
        let mut length = 0usize;
        unsafe {
            while *pointer.add(length) != 0 {
                length += 1;
            }
            let slice = std::slice::from_raw_parts(pointer, length);
            OsString::from_wide(slice).to_string_lossy().into_owned()
        }
    }
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;

    #[test]
    fn loopback_routes_through_loopback() {
        let route = route_to("127.0.0.1".parse().unwrap()).unwrap();
        assert!(
            route.interface.to_lowercase().contains("loopback"),
            "unexpected interface {}",
            route.interface
        );
        assert_eq!(route.source, "127.0.0.1".parse::<IpAddr>().unwrap());
    }

    #[test]
    fn vpn_name_matching_is_case_insensitive() {
        assert!(is_vpn_name("ProtonVPN"));
        assert!(is_vpn_name("WireGuard Tunnel"));
        assert!(!is_vpn_name("Wi-Fi"));
    }
}

//! Library seams for the ftx CLI.
//!
//! The ordinary CLI entry point remains in `main.rs`; these library modules
//! expose opt-in guarded transport and preservation-failover integration for
//! focused tests and callers without changing default CLI behavior.

pub mod failover;
pub mod guarded_sender;
pub mod local_ip;
pub mod watch;
#[cfg(all(windows, not(test)))]
mod vpn;
#[cfg(all(windows, not(test)))]
mod native;
#[cfg(windows)]
mod direct_native;

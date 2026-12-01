//! Native host for rebsync-core. Core holds the portable model and rules and
//! builds for wasm; this crate performs the I/O a native box provides:
//! subprocesses, Unix sockets, network clients and filesystem walks.
pub mod repos;

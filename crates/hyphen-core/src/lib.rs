//! Core of Hyphen: device identity, protected storage, configuration and
//! the signed group-membership log, the QUIC transport with mutual TLS, pairing,
//! discovery, clipboard sync and the node runtime that assembles them.

pub(crate) mod budget;
pub mod clipboard;
pub mod config;
pub mod discovery;
pub mod identity;
#[cfg(windows)]
pub mod instance;
pub mod membership;
pub mod node;
pub mod pairing;
pub mod store;
pub mod sync;
pub(crate) mod tls;
pub mod transfer;
pub mod transport;
pub(crate) mod wire;

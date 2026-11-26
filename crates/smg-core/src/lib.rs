//! Core of share-my-glue: device identity, protected storage, configuration and
//! the signed group-membership log, and the QUIC transport with mutual TLS.

pub mod clipboard;
pub mod config;
pub mod discovery;
pub mod identity;
pub mod membership;
pub mod pairing;
pub mod store;
pub mod sync;
pub(crate) mod tls;
pub mod transport;

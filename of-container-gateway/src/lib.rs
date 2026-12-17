//! Project-network DNS and container → Worker gateway for standalone
//! containers (containers-unified-design §5.3, §8.9).
//!
//! The runner writes a read-only [`map`]; this crate's binary follows it and
//! serves `<gateway>:53` and `<gateway>:80` on every project bridge. It runs
//! as its own non-root process with only `CAP_NET_BIND_SERVICE`, no
//! docker.sock and no write access to anything the runner owns.

pub mod map;
pub mod public_tcp;

#[cfg(feature = "server")]
pub mod dns;
#[cfg(feature = "server")]
pub mod http;
#[cfg(feature = "server")]
pub mod server;
#[cfg(feature = "server")]
pub mod tcp_ingress;

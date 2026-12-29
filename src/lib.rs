//! Kariz: a high-performance, resource-efficient tunnel core.

pub mod allocator;
pub mod bench;
pub mod config;
pub mod control;
pub mod crypto;
pub mod link;
pub mod mux;
pub mod proto;
pub mod proxy_header;
pub mod session;
pub mod transport;
pub mod ulink;

mod auto;
mod channel;
mod conntrack;
mod entry;
mod exit;
mod gre;
mod limit;
pub mod listen;
mod relay;
pub mod speedtest;
pub mod stats;
mod udp;
pub mod wire;

use config::{Config, Role};

/// Runs one side of the tunnel until a fatal error occurs.
pub async fn run(config: Config) -> anyhow::Result<()> {
    // A `gre` tunnel is carried by the kernel: this side keeps its forwarding rules and
    // watches the link (`gre.rs`).
    if config.tunnel.transport == config::TransportKind::Gre {
        return gre::run(config).await;
    }
    match config.role {
        Role::Entry => entry::run(config).await,
        Role::Exit => exit::run(config).await,
    }
}

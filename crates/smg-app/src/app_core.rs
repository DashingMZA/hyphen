//! The node as the application drives it: start-up from the data folder, a status
//! snapshot for the tray, pause toggling and shutdown. Free of any UI library.

use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;

use smg_core::clipboard::Clipboard;
use smg_core::config::Config;
use smg_core::membership::Membership;
use smg_core::node::{MemberStatus, Node, NodeError, NodeHandle, NodeOptions};
use smg_core::store::Protector;
use tokio::sync::Mutex;

#[derive(Clone)]
pub struct AppOptions {
    pub data_dir: PathBuf,
    pub mdns: bool,
    pub protector: Arc<dyn Protector>,
    pub clipboard: Arc<dyn Clipboard>,
    /// `0.0.0.0` in the application; `127.0.0.1` in tests.
    pub bind_ip: IpAddr,
    /// Tests: `Some(0)` for an ephemeral port; `None` = `config.port`.
    pub port_override: Option<u16>,
}

/// What the tray shows.
#[derive(Clone, Debug)]
pub struct Status {
    pub paused: bool,
    /// Other members with an established connection.
    pub connected: usize,
    pub in_group: bool,
    /// Active members, ourselves included.
    pub members: Vec<MemberStatus>,
}

struct Shared {
    node: NodeHandle,
    data_dir: PathBuf,
    /// The pause state set through this core (the node starts unpaused). Held
    /// across the node call so two toggles never interleave.
    paused: Mutex<bool>,
}

/// Cheap to clone (one `Arc` inside).
#[derive(Clone)]
pub struct AppCore {
    shared: Arc<Shared>,
}

impl AppCore {
    /// `Config::load(data_dir)`, bind (`bind_ip`, `port_override` or `config.port`),
    /// `Node::start`.
    pub async fn start(opts: AppOptions) -> Result<AppCore, NodeError> {
        let AppOptions {
            data_dir,
            mdns,
            protector,
            clipboard,
            bind_ip,
            port_override,
        } = opts;
        let config = Config::load(&data_dir);
        let bind = SocketAddr::new(bind_ip, port_override.unwrap_or(config.port));
        let node = Node::start(NodeOptions {
            data_dir: data_dir.clone(),
            config,
            bind,
            mdns,
            protector,
            clipboard,
        })
        .await?;
        tracing::info!(addr = %node.local_addr(), "application core started");
        Ok(AppCore {
            shared: Arc::new(Shared {
                node,
                data_dir,
                paused: Mutex::new(false),
            }),
        })
    }

    pub fn node(&self) -> &NodeHandle {
        &self.shared.node
    }

    pub async fn status(&self) -> Status {
        let paused = *self.shared.paused.lock().await;
        let members = self.shared.node.members().await;
        let connected = members.iter().filter(|m| !m.is_self && m.connected).count();
        // Other active members decide; otherwise a stored log (alone after every
        // other member was revoked) says so, read off the async workers.
        let in_group = members.len() > 1 || {
            let dir = self.shared.data_dir.clone();
            tokio::task::spawn_blocking(move || Membership::is_stored(&dir))
                .await
                .unwrap_or_else(|e| {
                    tracing::warn!(error = %e, "membership check failed");
                    false
                })
        };
        Status {
            paused,
            connected,
            in_group,
            members,
        }
    }

    /// Returns the new paused state.
    pub async fn toggle_pause(&self) -> bool {
        let mut paused = self.shared.paused.lock().await;
        let new = !*paused;
        self.shared.node.set_paused(new).await;
        *paused = new;
        new
    }

    /// Stops the node and waits for it (bounded). Other clones then see a stopped
    /// node (empty member list, refused commands).
    pub async fn shutdown(&self) {
        self.shared.node.clone().shutdown().await;
    }
}

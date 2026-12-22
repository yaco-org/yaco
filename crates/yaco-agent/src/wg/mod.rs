//! One WireGuard interface, with the kernel or the userspace implementation.
//!
//! The kernel implementation is faster and needs the WireGuard kernel module.
//! The userspace implementation (`userspace`) runs in threads of the agent
//! and needs `/dev/net/tun`.
//! Both speak the same protocol, so the nodes of a cluster can use different ones.

mod userspace;

use anyhow::Context;
use defguard_wireguard_rs::key::Key;
use defguard_wireguard_rs::peer::Peer;
use defguard_wireguard_rs::{InterfaceConfiguration, Kernel, WGApi, WireguardInterfaceApi};
use serde::{Deserialize, Serialize};

use self::userspace::Tunnel;

/// The value of `node.wireguard`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum WireguardMode {
    /// The kernel implementation, or userspace if the kernel cannot create the interface.
    #[default]
    Auto,
    Kernel,
    Userspace,
}

enum Backend {
    Kernel(WGApi<Kernel>),
    /// None only if `Interface::configure` failed to replace the tunnel.
    Userspace(Option<Tunnel>),
}

/// A WireGuard interface of this node.
pub struct Interface {
    name: String,
    backend: Backend,
}

impl Interface {
    /// Creates the interface, with no configuration.
    ///
    /// A kernel interface left behind by a crashed agent is reused.
    /// A userspace interface disappears with its process.
    pub fn create(name: &str, mode: WireguardMode) -> anyhow::Result<Interface> {
        let backend = match mode {
            WireguardMode::Kernel => create_kernel(name)?,
            WireguardMode::Userspace => create_userspace(name)?,
            WireguardMode::Auto => match create_kernel(name) {
                Ok(backend) => backend,
                Err(err) => {
                    tracing::warn!("{err:#}. Trying userspace WireGuard, which is slower");
                    create_userspace(name)?
                }
            },
        };
        Ok(Interface {
            name: name.to_string(),
            backend,
        })
    }

    /// Replaces the key, the addresses and the peers of the interface.
    pub fn configure(&mut self, config: &InterfaceConfiguration) -> anyhow::Result<()> {
        match &mut self.backend {
            Backend::Kernel(api) => api.configure_interface(config).map_err(Into::into),
            Backend::Userspace(tunnel) => {
                // Only a new tunnel is free of the old addresses.
                if tunnel.as_ref().is_some_and(Tunnel::is_configured) {
                    *tunnel = None;
                    userspace::wait_until_closed(&self.name)?;
                    *tunnel = Some(Tunnel::create(&self.name)?);
                }
                open(tunnel).and_then(|tunnel| tunnel.configure(config))
            }
        }
        .with_context(|| format!("cannot configure interface {}", self.name))
    }

    /// Adds `peer`, or replaces the configured peer with the same key.
    pub fn configure_peer(&mut self, peer: &Peer) -> anyhow::Result<()> {
        match &mut self.backend {
            Backend::Kernel(api) => Ok(api.configure_peer(peer)?),
            Backend::Userspace(tunnel) => open(tunnel)?.configure_peer(peer),
        }
    }

    pub fn remove_peer(&mut self, public_key: &Key) -> anyhow::Result<()> {
        match &mut self.backend {
            Backend::Kernel(api) => Ok(api.remove_peer(public_key)?),
            Backend::Userspace(tunnel) => open(tunnel)?.remove_peer(public_key),
        }
    }

    /// Removes the interface.
    ///
    /// Only logs a failure: the agent stops anyway,
    /// and the next start reuses a leftover interface.
    /// Known failure of the kernel implementation:
    /// `remove_interface` also clears DNS settings of the interface,
    /// and fails on hosts with neither systemd-resolved nor resolvconf.
    /// Then the kernel interface stays.
    pub fn remove(self) {
        let result = match self.backend {
            Backend::Kernel(api) => api.remove_interface(),
            Backend::Userspace(tunnel) => {
                drop(tunnel);
                Ok(())
            }
        };
        match result {
            Ok(()) => tracing::info!("removed interface {}", self.name),
            Err(err) => tracing::warn!("cannot remove interface {}: {err}", self.name),
        }
    }
}

fn create_kernel(name: &str) -> anyhow::Result<Backend> {
    let mut api = WGApi::<Kernel>::new(name)?;
    api.create_interface()
        .with_context(|| format!("cannot create kernel WireGuard interface {name}"))?;
    tracing::info!("created kernel WireGuard interface {name}");
    Ok(Backend::Kernel(api))
}

fn create_userspace(name: &str) -> anyhow::Result<Backend> {
    let tunnel = Tunnel::create(name)?;
    tracing::info!("created userspace WireGuard interface {name}");
    Ok(Backend::Userspace(Some(tunnel)))
}

fn open(tunnel: &mut Option<Tunnel>) -> anyhow::Result<&mut Tunnel> {
    tunnel.as_mut().context("the userspace tunnel is closed")
}

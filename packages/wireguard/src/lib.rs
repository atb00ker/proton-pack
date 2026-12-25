//! The container's WireGuard interface on the Linux kernel, set up over netlink: no `wg` or
//! `ip` binaries in the image. Needs `NET_ADMIN` in the container and the WireGuard module on
//! the host.
//!
//! All of the container's traffic goes through the interface the way `wg-quick` does it (a
//! routing table for everything but WireGuard's own packets, marked with a firewall mark).
//! Switching servers swaps the peer on the same interface, and a dead peer holds traffic
//! instead of letting it out around the tunnel.

mod firewall;
mod routes;

use std::fs;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::str::FromStr;
use std::sync::{Mutex, PoisonError};
use std::time::UNIX_EPOCH;

use defguard_wireguard_rs::error::WireguardInterfaceError;
use defguard_wireguard_rs::key::Key;
use defguard_wireguard_rs::net::IpAddrMask;
use defguard_wireguard_rs::peer::Peer as WireguardPeer;
use defguard_wireguard_rs::{InterfaceConfiguration, Kernel, WGApi, WireguardInterfaceApi};
use proton_pack_core::{DomainError, DomainResult, Peer, Traffic, TunnelDriver};

pub use crate::routes::Network;
use crate::routes::Via;

/// Keeps NAT mappings and the handshake schedule alive while the tunnel is idle.
const KEEPALIVE_SECONDS: u16 = 25;
const MTU: u32 = 1420;
const SRC_VALID_MARK: &str = "/proc/sys/net/ipv4/conf/all/src_valid_mark";

/// Mark for the broker's own Proton API and resolver sockets. WireGuard chooses its own mark.
pub const CONTROL_MARK: u32 = 0x5050_0001;

pub fn authorize_proton_addresses(addresses: &[Ipv4Addr]) -> std::io::Result<()> {
    firewall::authorize(addresses)
}

struct Interface {
    api: WGApi<Kernel>,
    peer_key: Key,
    usable: bool,
}

pub struct KernelTunnel {
    name: String,
    local_networks: Vec<Network>,
    interface: Mutex<Option<Interface>>,
    logs_dns_denials: bool,
}

impl KernelTunnel {
    /// `local_networks` keep reaching the container directly (the LAN that publishes the API);
    /// everything else goes through the tunnel.
    pub fn new(name: &str, local_networks: Vec<Network>, resolver: Ipv4Addr) -> DomainResult<Self> {
        let logs_dns_denials = firewall::install(name, &local_networks, resolver)
            .map_err(|error| DomainError::internal("wireguard.firewall.configure.failed", error))?;
        routes::control_egress(CONTROL_MARK)
            .map_err(|error| DomainError::internal("wireguard.routes.control.failed", error))?;
        Ok(Self {
            name: name.to_owned(),
            local_networks,
            interface: Mutex::new(None),
            logs_dns_denials,
        })
    }

    pub fn logs_dns_denials(&self) -> bool {
        self.logs_dns_denials
    }

    fn create(&self, private_key: &str, peer: &WireguardPeer) -> DomainResult<WGApi<Kernel>> {
        let table = fs::read_to_string("/proc/net/route")
            .map_err(|error| DomainError::internal("wireguard.routes.read.failed", error))?;
        let gateway = routes::default_gateway(&table).ok_or_else(|| {
            DomainError::internal("wireguard.routes.no-default", "no IPv4 default route")
        })?;

        let mut api = WGApi::<Kernel>::new(self.name.clone())
            .map_err(|error| DomainError::internal("wireguard.interface.open.failed", error))?;
        api.create_interface()
            .map_err(|error| DomainError::internal("wireguard.interface.create.failed", error))?;
        let address = IpAddrMask::from_str(proton_pack_core::TUNNEL_ADDRESS)
            .map_err(|error| DomainError::internal("wireguard.address.invalid", error))?;
        api.configure_interface(&InterfaceConfiguration {
            name: self.name.clone(),
            prvkey: private_key.to_owned(),
            addresses: vec![address],
            port: 0,
            peers: vec![peer.clone()],
            mtu: Some(MTU),
            fwmark: None,
        })
        .map_err(|error| DomainError::internal("wireguard.interface.configure.failed", error))?;

        for network in &self.local_networks {
            routes::add(*network, &Via::Gateway(gateway))
                .map_err(|error| DomainError::internal("wireguard.routes.local.failed", error))?;
        }
        let index = routes::interface_index(&self.name)
            .map_err(|error| DomainError::internal("wireguard.interface.index.failed", error))?;
        let dns = Network {
            address: Ipv4Addr::from_str(proton_pack_core::TUNNEL_DNS)
                .map_err(|error| DomainError::internal("wireguard.dns.parse.failed", error))?,
            prefix: 32,
        };
        routes::add(dns, &Via::Device(index))
            .map_err(|error| DomainError::internal("wireguard.routes.dns.failed", error))?;

        match api.configure_peer_routing(std::slice::from_ref(peer)) {
            Err(error) if !only_mark_failed(&error, src_valid_mark_set()) => Err(
                DomainError::internal("wireguard.routes.default.failed", error),
            ),
            _ => Ok(api),
        }
    }
}

impl TunnelDriver for KernelTunnel {
    fn generate_key(&self) -> DomainResult<(String, String)> {
        let private = Key::generate();
        Ok((private.to_string(), private.public_key().to_string()))
    }

    fn connect(&self, private_key: &str, peer: &Peer) -> DomainResult<()> {
        let wireguard_peer = wireguard_peer(peer)?;
        let Some(SocketAddr::V4(endpoint)) = wireguard_peer.endpoint else {
            return Err(DomainError::internal(
                "wireguard.peer.endpoint.invalid",
                "expected IPv4 endpoint",
            ));
        };
        let mut interface = self
            .interface
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        // Close the old peer's exception before changing the interface. An unsuccessful
        // change leaves the chain in place and the tunnel out of readiness.
        if let Some(current) = interface.as_mut() {
            current.usable = false;
        }
        firewall::configure_peer(None)
            .map_err(|error| DomainError::internal("wireguard.firewall.configure.failed", error))?;
        match interface.as_mut() {
            None => {
                let api = self.create(private_key, &wireguard_peer)?;
                *interface = Some(Interface {
                    api,
                    peer_key: wireguard_peer.public_key,
                    usable: false,
                });
            }
            Some(current) => {
                current
                    .api
                    .configure_peer(&wireguard_peer)
                    .map_err(|error| {
                        DomainError::internal("wireguard.peer.configure.failed", error)
                    })?;
                if current.peer_key != wireguard_peer.public_key {
                    current
                        .api
                        .remove_peer(&current.peer_key)
                        .map_err(|error| {
                            DomainError::internal("wireguard.peer.remove.failed", error)
                        })?;
                    current.peer_key = wireguard_peer.public_key;
                }
            }
        }
        let current = interface.as_mut().ok_or_else(|| {
            DomainError::internal("wireguard.interface.open.failed", "interface unavailable")
        })?;
        let mark = current
            .api
            .read_interface_data()
            .map_err(|error| DomainError::internal("wireguard.interface.read.failed", error))?
            .fwmark
            .filter(|mark| *mark != 0 && *mark != CONTROL_MARK)
            .ok_or_else(|| {
                DomainError::internal(
                    "wireguard.firewall.mark.missing",
                    "WireGuard mark unavailable",
                )
            })?;
        firewall::configure_peer(Some((mark, endpoint)))
            .map_err(|error| DomainError::internal("wireguard.firewall.configure.failed", error))?;
        current.usable = true;
        Ok(())
    }

    fn traffic(&self) -> DomainResult<Traffic> {
        let interface = self
            .interface
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let Some(current) = interface.as_ref().filter(|current| current.usable) else {
            return Ok(Traffic::default());
        };
        let host = current
            .api
            .read_interface_data()
            .map_err(|error| DomainError::internal("wireguard.interface.read.failed", error))?;
        Ok(host
            .peers
            .get(&current.peer_key)
            .map_or_else(Traffic::default, |peer| Traffic {
                last_handshake: peer
                    .last_handshake
                    .and_then(|time| time.duration_since(UNIX_EPOCH).ok())
                    .and_then(|elapsed| i64::try_from(elapsed.as_secs()).ok())
                    .filter(|seconds| *seconds > 0),
                rx_bytes: peer.rx_bytes,
                tx_bytes: peer.tx_bytes,
            }))
    }
}

fn wireguard_peer(peer: &Peer) -> DomainResult<WireguardPeer> {
    let key = Key::try_from(peer.server_public_key.as_str())
        .map_err(|error| DomainError::internal("wireguard.peer.key.invalid", error))?;
    let endpoint = SocketAddr::from_str(&peer.endpoint)
        .map_err(|error| DomainError::internal("wireguard.peer.endpoint.invalid", error))?;
    let mut wireguard_peer = WireguardPeer::new(key);
    wireguard_peer.endpoint = Some(endpoint);
    wireguard_peer.persistent_keepalive_interval = Some(KEEPALIVE_SECONDS);
    wireguard_peer.allowed_ips = vec![IpAddrMask::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)];
    Ok(wireguard_peer)
}

/// True when every route and rule is in place and only the last step failed: the library writes
/// `src_valid_mark`, which a container can only read; Docker sets it through `sysctls`. Routes and
/// rules fail with a netlink error, and without them traffic would leave around the tunnel.
fn only_mark_failed(error: &WireguardInterfaceError, mark_set: bool) -> bool {
    mark_set && matches!(error, WireguardInterfaceError::IoError(_))
}

fn src_valid_mark_set() -> bool {
    fs::read_to_string(SRC_VALID_MARK).is_ok_and(|value| value.trim() == "1")
}

#[cfg(test)]
mod tests {
    use std::io;

    use super::*;

    #[test]
    fn only_the_read_only_mark_is_forgiven() {
        let mark = WireguardInterfaceError::IoError(io::ErrorKind::ReadOnlyFilesystem.into());
        assert!(only_mark_failed(&mark, true));
        assert!(!only_mark_failed(&mark, false));

        let rule = WireguardInterfaceError::NetlinkError("Failed to add rule".to_owned());
        assert!(!only_mark_failed(&rule, true));
    }
}

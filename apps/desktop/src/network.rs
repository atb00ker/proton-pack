//! Own the desktop's WireGuard device, policy routing, DNS link and traffic guard.

use std::net::{Ipv4Addr, SocketAddrV4};
use std::process::Command;
use std::time::SystemTime;

use defguard_wireguard_rs::key::Key;
use defguard_wireguard_rs::net::IpAddrMask;
use defguard_wireguard_rs::peer::Peer;
use defguard_wireguard_rs::{InterfaceConfiguration, Kernel, WGApi, WireguardInterfaceApi};

use proton_pack_contracts::SignedPeerPayload;
use proton_pack_core::{BoxError, HANDSHAKE_STALE_SECONDS, TUNNEL_KEEPALIVE_SECONDS, TUNNEL_MTU};
use serde::Deserialize;

use crate::broker;

mod guard;
mod policy;

use self::guard::{NFT_TABLE, owned_table};
use self::policy::{check_route_table, reconcile_endpoint, reconcile_ipv6, reconcile_rules};

const DEVICE: &str = "protonpack0";
const OWNER: &str = "proton-pack desktop";
const TABLE: &str = "51821";
const MARK: &str = "0x50500002";
const PROTOCOL: &str = "240";

pub struct Network {
    broker: Option<SocketAddrV4>,
    installed_guard: Option<String>,
}

impl Network {
    pub fn new(broker: Option<SocketAddrV4>) -> Self {
        Self {
            broker,
            installed_guard: None,
        }
    }

    pub fn enable(&mut self) -> Result<(), BoxError> {
        check_route_table()?;
        reconcile_rules(self.broker.map(|address| *address.ip()), false)?;
        reconcile_ipv6(true, false)?;
        if let Err(error) = self.hold() {
            self.off()?;
            return Err(error);
        }
        Ok(())
    }

    pub fn hold(&mut self) -> Result<(), BoxError> {
        self.install_guard(None)?;
        reconcile_ipv6(true, true)?;
        if let Some(broker) = self.broker {
            check_route_table()?;
            reconcile_rules(Some(*broker.ip()), true)?;
        }
        Ok(())
    }

    pub fn hold_before_config() -> Result<(), BoxError> {
        guard::install(None, None)?;
        reconcile_ipv6(true, true)?;
        Ok(())
    }

    pub fn refresh(&mut self, grant: &SignedPeerPayload) -> Result<(), BoxError> {
        self.install_guard(Some(grant))
    }

    pub fn recover(&mut self, grant: Option<&SignedPeerPayload>) -> Result<(), BoxError> {
        if self.protected()? {
            return Ok(());
        }
        let current = grant.filter(|grant| broker::now() < grant.certificate_expires_at);
        self.hold()?;
        if let Some(grant) = current {
            self.refresh(grant)?;
        }
        Ok(())
    }

    pub fn connect(
        &mut self,
        private_key: &Key,
        grant: &SignedPeerPayload,
    ) -> Result<(), BoxError> {
        self.hold()?;
        // Strict rp_filter checks the peer's return path without WireGuard's socket mark.
        // Keep this lookup scoped to the signed endpoint. The guard still requires the mark.
        let endpoint = grant.data.endpoint.parse::<SocketAddrV4>()?;
        reconcile_endpoint(Some(*endpoint.ip()))?;
        if !owned_link()? {
            run("ip", &["link", "add", DEVICE, "type", "wireguard"])?;
            run("ip", &["link", "set", "dev", DEVICE, "alias", OWNER])?;
        }
        let api = WGApi::<Kernel>::new(DEVICE.to_owned())?;
        let mut peer = Peer::new(Key::try_from(grant.data.server_public_key.as_str())?);
        peer.endpoint = Some(endpoint.into());
        peer.allowed_ips = vec![IpAddrMask::new(Ipv4Addr::UNSPECIFIED.into(), 0)];
        peer.persistent_keepalive_interval = Some(TUNNEL_KEEPALIVE_SECONDS);
        let mark = u32::from_str_radix(MARK.trim_start_matches("0x"), 16)?;
        api.configure_interface(&InterfaceConfiguration {
            name: DEVICE.to_owned(),
            prvkey: private_key.to_string(),
            addresses: vec![grant.data.address.parse()?],
            port: 0,
            peers: vec![peer],
            mtu: Some(TUNNEL_MTU),
            fwmark: Some(mark),
        })?;
        run("ip", &["link", "set", "dev", DEVICE, "up"])?;
        run(
            "ip",
            &[
                "-4", "route", "replace", "default", "dev", DEVICE, "table", TABLE, "proto",
                PROTOCOL,
            ],
        )?;
        run("resolvectl", &["dns", DEVICE, &grant.data.dns])?;
        run("resolvectl", &["domain", DEVICE, "~."])?;
        self.refresh(grant)
    }

    pub fn off(&mut self) -> Result<(), BoxError> {
        let had_guard = owned_table()?.is_some();
        reconcile_endpoint(None)?;
        reconcile_rules(None, true)?;
        reconcile_ipv6(false, true)?;
        if owned_link()? {
            check_route_table()?;
            run("ip", &["link", "delete", "dev", DEVICE])?;
        }
        if had_guard {
            run("nft", &["delete", "table", "inet", NFT_TABLE])?;
        }
        self.installed_guard = None;
        Ok(())
    }

    pub fn up(&self, grant: &SignedPeerPayload) -> bool {
        self.protected().unwrap_or(false)
            && self
                .installed_guard
                .as_ref()
                .is_some_and(|rules| rules.contains("meta time <"))
            && self.tunnel_ready(grant)
    }

    fn protected(&self) -> Result<bool, BoxError> {
        Ok(self.installed_guard.is_some()
            && owned_table()? == self.installed_guard
            && reconcile_ipv6(true, false)?)
    }

    fn install_guard(&mut self, grant: Option<&SignedPeerPayload>) -> Result<(), BoxError> {
        self.installed_guard = None;
        guard::install(self.broker, grant)?;
        self.installed_guard = Some(owned_table()?.ok_or("The traffic guard is missing.")?);
        Ok(())
    }

    fn tunnel_ready(&self, grant: &SignedPeerPayload) -> bool {
        if broker::now() >= grant.certificate_expires_at {
            return false;
        }
        run("ip", &["-4", "route", "get", "192.0.2.255"]).is_ok_and(|route| {
            let mut fields = route.split_whitespace();
            fields.any(|field| field == "dev") && fields.next() == Some(DEVICE)
        }) && Self::recent_handshake(grant)
    }

    fn recent_handshake(grant: &SignedPeerPayload) -> bool {
        let Ok(peer) = Key::try_from(grant.data.server_public_key.as_str()) else {
            return false;
        };
        let Ok(api) = WGApi::<Kernel>::new(DEVICE.to_owned()) else {
            return false;
        };
        api.read_interface_data().is_ok_and(|host| {
            host.peers
                .get(&peer)
                .and_then(|peer| peer.last_handshake)
                .and_then(|time| SystemTime::now().duration_since(time).ok())
                .is_some_and(|elapsed| elapsed.as_secs() < HANDSHAKE_STALE_SECONDS.unsigned_abs())
        })
    }
}

#[derive(Deserialize)]
struct Link {
    ifname: String,
    ifalias: Option<String>,
}

fn owned_link() -> Result<bool, BoxError> {
    let output = run("ip", &["-j", "link", "show"])?;
    match serde_json::from_str::<Vec<Link>>(&output)?
        .into_iter()
        .find(|link| link.ifname == DEVICE)
    {
        Some(link) if link.ifalias.as_deref() == Some(OWNER) => Ok(true),
        Some(_) => Err("The WireGuard interface name is already in use.".into()),
        None => Ok(false),
    }
}

fn run(name: &str, args: &[&str]) -> Result<String, BoxError> {
    let output = Command::new("timeout")
        .args(["-k", "1s", "5s", name])
        .args(args)
        .output()?;
    if !output.status.success() {
        return Err(format!(
            "{name} failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        )
        .into());
    }
    Ok(String::from_utf8(output.stdout)?)
}

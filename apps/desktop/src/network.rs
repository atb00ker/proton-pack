//! Own the desktop's WireGuard device, policy routing, DNS link and traffic guard.

use std::io::Write;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddrV4};
use std::process::{Command, Stdio};
use std::time::SystemTime;

use defguard_wireguard_rs::key::Key;
use defguard_wireguard_rs::net::IpAddrMask;
use defguard_wireguard_rs::peer::Peer;
use defguard_wireguard_rs::{InterfaceConfiguration, Kernel, WGApi, WireguardInterfaceApi};

use proton_pack_contracts::SignedPeerPayload;
use proton_pack_core::{
    BoxError, HANDSHAKE_STALE_SECONDS, TUNNEL_DNS, TUNNEL_KEEPALIVE_SECONDS, TUNNEL_MTU,
};
use serde::Deserialize;

use crate::broker;

const DEVICE: &str = "protonpack0";
const OWNER: &str = "proton-pack desktop";
const TABLE: &str = "51821";
const MARK: &str = "0x50500002";
const ENDPOINT_RULE: u32 = 5289;
const BROKER_RULE: u32 = 5291;
const PROTOCOL: &str = "240";
const NFT_TABLE: &str = "proton_pack_desktop";
const LOCAL: &[(u32, (Ipv4Addr, u8))] = &[
    (5294, (Ipv4Addr::new(10, 0, 0, 0), 8)),
    (5296, (Ipv4Addr::new(172, 16, 0, 0), 12)),
    (5298, (Ipv4Addr::new(192, 168, 0, 0), 16)),
    (5300, (Ipv4Addr::new(169, 254, 0, 0), 16)),
];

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
        Self::guard(None, None)?;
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
        Self::guard(self.broker, grant)?;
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

    fn guard(
        broker: Option<SocketAddrV4>,
        grant: Option<&SignedPeerPayload>,
    ) -> Result<(), BoxError> {
        let mut rules = String::new();
        if owned_table()?.is_some() {
            rules += &format!("delete table inet {NFT_TABLE}\n");
        }
        rules += &format!(
            "table inet {NFT_TABLE} {{\n comment \"Proton Pack desktop guard v1\"\n\
                  chain output {{ type filter hook output priority filter; policy drop;\n\
                  oifname \"lo\" accept\n\
                  meta skuid 0 ip protocol udp udp sport 68 udp dport 67 accept\n"
        );
        if let Some(broker) = broker {
            rules += &format!(
                "meta skuid 0 ip daddr {} tcp dport {} accept\n",
                broker.ip(),
                broker.port()
            );
        }
        let mut tunnel_rule = String::new();
        if let Some(grant) = grant {
            let deadline = run(
                "date",
                &[
                    "-u",
                    "-d",
                    &format!("@{}", grant.certificate_expires_at),
                    "+%Y-%m-%d %H:%M:%S",
                ],
            )?;
            let expiry = deadline.trim();
            let endpoint = grant.data.endpoint.parse::<SocketAddrV4>()?;
            tunnel_rule =
                format!("meta nfproto ipv4 oifname \"{DEVICE}\" meta time < \"{expiry}\" accept\n");
            rules += &tunnel_rule;
            rules += &format!(
                "meta mark {MARK} ip daddr {} udp dport {} meta time < \"{expiry}\" accept\n",
                endpoint.ip(),
                endpoint.port(),
            );
        }
        rules += &format!(
            "oifname \"tailscale0\" ip daddr 100.100.100.100 udp dport 53 accept\n\
                  oifname \"tailscale0\" ip daddr 100.100.100.100 tcp dport 53 accept\n\
                  udp dport 53 drop\n\
                  tcp dport 53 drop\n\
                  ip daddr {TUNNEL_DNS} drop\n\
                  meta skuid 0 meta nfproto ipv4 meta mark & 0x00ff0000 == 0x00080000 meta l4proto {{ tcp, udp }} accept\n"
        );
        let mut local = String::from(
            "oifname \"tailscale0\" ip daddr 100.64.0.0/10 accept\n\
             oifname \"tailscale0\" ip6 daddr fd7a:115c:a1e0::/48 accept\n",
        );
        for route in direct_routes("-4")? {
            local += &format!(
                "oifname \"{}\" ip daddr {} accept\n",
                route.device, route.destination
            );
        }
        for route in direct_routes("-6")? {
            local += &format!(
                "oifname \"{}\" ip6 daddr {} accept\n",
                route.device, route.destination
            );
            rules += &format!(
                "oifname \"{}\" ip6 daddr ff02::/16 ip6 hoplimit 255 icmpv6 type \
                 {{ nd-router-solicit, nd-neighbor-solicit, nd-neighbor-advert }} accept\n",
                route.device
            );
        }
        rules += &local;
        rules += "}\nchain forward { type filter hook forward priority filter; policy drop;\n";
        rules += &tunnel_rule;
        rules += &local;
        rules += "}\n}\n";
        let mut child = Command::new("timeout")
            .args(["-k", "1s", "5s", "nft", "-f", "-"])
            .env("TZ", "UTC0")
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()?;
        let mut input = child.stdin.take().ok_or("Could not send rules to nft.")?;
        input.write_all(rules.as_bytes())?;
        drop(input);
        let result = child.wait_with_output()?;
        if !result.status.success() {
            return Err(format!(
                "The traffic guard could not be installed: {}",
                String::from_utf8_lossy(&result.stderr).trim()
            )
            .into());
        }
        Ok(())
    }
}

fn owned_table() -> Result<Option<String>, BoxError> {
    let list = run("nft", &["list", "tables"])?;
    if !list
        .lines()
        .any(|line| line.trim() == format!("table inet {NFT_TABLE}"))
    {
        return Ok(None);
    }
    let table = run("nft", &["-s", "list", "table", "inet", NFT_TABLE])?;
    if !table.contains("comment \"Proton Pack desktop guard v1\"") {
        return Err("The nftables table name reserved for Proton Pack is already in use.".into());
    }
    Ok(Some(table))
}

#[derive(Deserialize)]
struct DirectRoute {
    #[serde(rename = "dst")]
    destination: String,
    #[serde(rename = "dev", default)]
    device: String,
    gateway: Option<IpAddr>,
}

fn direct_routes(family: &str) -> Result<Vec<DirectRoute>, BoxError> {
    let mut args = vec!["-j", family, "route", "show", "table", "main"];
    if family == "-4" {
        args.extend(["scope", "link"]);
    }
    let routes = run("ip", &args)?;
    parse_routes(family, &routes)
}

fn parse_routes(family: &str, routes: &str) -> Result<Vec<DirectRoute>, BoxError> {
    let routes: Vec<DirectRoute> = serde_json::from_str(routes)?;
    Ok(routes
        .into_iter()
        .filter(|route| {
            if route.gateway.is_some()
                || route.device.is_empty()
                || route.device == DEVICE
                || !route
                    .device
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte))
            {
                return false;
            }
            let (address, prefix) = route.destination.split_once('/').unwrap_or((
                &route.destination,
                if family == "-4" { "32" } else { "128" },
            ));
            let Ok(prefix) = prefix.parse::<u8>() else {
                return false;
            };
            match address.parse::<IpAddr>() {
                Ok(IpAddr::V4(address)) if family == "-4" => match address.octets() {
                    [10, ..] => (8..=32).contains(&prefix),
                    [172, second, ..] if (16..=31).contains(&second) => (12..=32).contains(&prefix),
                    [192, 168, ..] | [169, 254, ..] => (16..=32).contains(&prefix),
                    _ => false,
                },
                Ok(IpAddr::V6(address)) if family == "-6" => {
                    (address.is_unique_local() && (7..=128).contains(&prefix))
                        || (address.is_unicast_link_local() && (10..=128).contains(&prefix))
                }
                _ => false,
            }
        })
        .collect())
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

#[derive(Deserialize)]
struct Route {
    table: Option<String>,
    dst: String,
    dev: Option<String>,
    protocol: Option<String>,
    #[serde(rename = "type")]
    kind: String,
}

fn check_route_table() -> Result<(), BoxError> {
    let output = run(
        "ip",
        &["-j", "-N", "-d", "-4", "route", "show", "table", "all"],
    )?;
    let routes: Vec<Route> = serde_json::from_str(&output)?;
    let mut reserved = routes
        .iter()
        .filter(|route| route.table.as_deref() == Some(TABLE));
    if let Some(route) = reserved.next()
        && (reserved.next().is_some()
            || route.dst != "default"
            || !matches!(route.kind.as_str(), "1" | "unicast")
            || route.protocol.as_deref() != Some(PROTOCOL)
            || route.dev.as_deref() != Some(DEVICE)
            || !owned_link()?)
    {
        return Err("The routing table reserved for Proton Pack is already in use.".into());
    }
    Ok(())
}

#[derive(Deserialize)]
struct Rule {
    priority: u32,
    protocol: Option<String>,
    iif: Option<String>,
    src: Option<String>,
    dst: Option<String>,
    dstlen: Option<u8>,
    table: Option<String>,
    action: Option<String>,
    fwmark: Option<String>,
    suppress_prefixlen: Option<u8>,
    #[serde(flatten)]
    extra: serde_json::Map<String, serde_json::Value>,
}

struct RuleSpec {
    priority: u32,
    destination: Option<(IpAddr, u8)>,
    table: Option<&'static str>,
    mark: Option<&'static str>,
    suppress_default: bool,
}

impl RuleSpec {
    fn accepts(&self, rule: &Rule, host_prefix: u8) -> bool {
        let dynamic = matches!(self.priority, ENDPOINT_RULE | BROKER_RULE);
        let destination_matches = match (self.destination, rule.dst.as_deref()) {
            (None, None) => !dynamic,
            (_, Some(address)) if dynamic => {
                address.parse::<Ipv4Addr>().is_ok() && rule.dstlen.unwrap_or(32) == 32
            }
            (Some((expected, prefix)), Some(address)) => {
                address.parse::<IpAddr>() == Ok(expected)
                    && rule.dstlen.unwrap_or(host_prefix) == prefix
            }
            _ => false,
        };
        rule.protocol.as_deref() == Some(PROTOCOL)
            && rule.iif.as_deref() == Some("lo")
            && rule.src.as_deref() == Some("all")
            && destination_matches
            && rule.table.as_deref() == self.table
            && match rule.action.as_deref() {
                None => self.table.is_some(),
                Some("7" | "unreachable") => self.table.is_none(),
                _ => false,
            }
            && rule.fwmark.as_deref() == self.mark
            && rule.suppress_prefixlen == self.suppress_default.then_some(0)
            && rule.extra.is_empty()
    }

    fn change(
        &self,
        family: &str,
        host_prefix: u8,
        operation: &str,
        rule: Option<&Rule>,
    ) -> Result<(), BoxError> {
        let priority = self.priority.to_string();
        let mut args = vec![family, "rule", operation, "pref", &priority, "iif", "lo"];
        let destination = if let Some(rule) = rule {
            rule.dst
                .as_ref()
                .map(|dst| format!("{dst}/{}", rule.dstlen.unwrap_or(host_prefix)))
        } else {
            self.destination
                .map(|(dst, prefix)| format!("{dst}/{prefix}"))
        };
        if let Some(destination) = &destination {
            args.extend(["to", destination]);
        }
        if let Some(mark) = self.mark {
            args.extend(["fwmark", mark]);
        }
        if let Some(table) = self.table {
            args.extend(["lookup", table]);
        } else {
            args.push("unreachable");
        }
        if self.suppress_default {
            args.extend(["suppress_prefixlength", "0"]);
        }
        args.extend(["protocol", PROTOCOL]);
        run("ip", &args)?;
        Ok(())
    }
}

fn reconcile_endpoint(endpoint: Option<Ipv4Addr>) -> Result<(), BoxError> {
    let rule = RuleSpec {
        priority: ENDPOINT_RULE,
        destination: endpoint.map(|address| (address.into(), 32)),
        table: Some("254"),
        mark: None,
        suppress_default: false,
    };
    reconcile("-4", &[rule], endpoint.is_some(), true)?;
    Ok(())
}

fn reconcile_rules(broker: Option<Ipv4Addr>, apply: bool) -> Result<(), BoxError> {
    let main = Some("254"); // RT_TABLE_MAIN in numeric iproute2 output.
    let dns = Some((TUNNEL_DNS.parse().expect("fixed IPv4 resolver"), 32));
    let mut specifications = vec![
        RuleSpec {
            priority: 5290,
            destination: None,
            table: main,
            mark: Some(MARK),
            suppress_default: false,
        },
        RuleSpec {
            priority: BROKER_RULE,
            destination: broker.map(|address| (address.into(), 32)),
            table: main,
            mark: None,
            suppress_default: false,
        },
        RuleSpec {
            priority: 5292,
            destination: dns,
            table: Some(TABLE),
            mark: None,
            suppress_default: false,
        },
        RuleSpec {
            priority: 5293,
            destination: dns,
            table: None,
            mark: None,
            suppress_default: false,
        },
    ];
    for &(priority, (address, prefix)) in LOCAL {
        for (offset, table) in [(0, main), (1, None)] {
            specifications.push(RuleSpec {
                priority: priority + offset,
                destination: Some((address.into(), prefix)),
                table,
                mark: None,
                suppress_default: offset == 0,
            });
        }
    }
    for (priority, table) in [(5302, Some(TABLE)), (5303, None)] {
        specifications.push(RuleSpec {
            priority,
            destination: None,
            table,
            mark: None,
            suppress_default: false,
        });
    }
    reconcile("-4", &specifications, broker.is_some(), apply)?;
    Ok(())
}

fn reconcile_ipv6(enabled: bool, apply: bool) -> Result<bool, BoxError> {
    let local = |priority, hextet, prefix| RuleSpec {
        priority,
        destination: Some((Ipv6Addr::new(hextet, 0, 0, 0, 0, 0, 0, 0).into(), prefix)),
        table: Some("254"),
        mark: None,
        suppress_default: true,
    };
    reconcile(
        "-6",
        &[
            local(5294, 0xfc00, 7),
            local(5296, 0xfe80, 10),
            local(5298, 0xff02, 16),
            RuleSpec {
                priority: 5303,
                destination: None,
                table: None,
                mark: None,
                suppress_default: false,
            },
        ],
        enabled,
        apply,
    )
}

fn reconcile(
    family: &str,
    specifications: &[RuleSpec],
    enabled: bool,
    apply: bool,
) -> Result<bool, BoxError> {
    let output = run("ip", &["-j", "-N", "-d", family, "rule", "show"])?;
    let rules: Vec<Rule> = serde_json::from_str(&output)?;
    let host_prefix = if family == "-4" { 32 } else { 128 };
    let mut present = Vec::new();
    for spec in specifications {
        let mut at_priority = rules.iter().filter(|rule| rule.priority == spec.priority);
        let first = at_priority.next();
        if enabled
            && let Some(rule) = first
            && (!spec.accepts(rule, host_prefix) || at_priority.next().is_some())
        {
            return Err("A routing priority reserved for Proton Pack is already in use.".into());
        }
        // While turning off, remove only a single exact owned rule per reserved priority.
        if !enabled {
            let mut matching = first
                .into_iter()
                .chain(at_priority)
                .filter(|rule| spec.accepts(rule, host_prefix));
            let exact = matching.next();
            if matching.next().is_some() {
                return Err("There are duplicate Proton Pack routing rules.".into());
            }
            present.push(exact);
        } else {
            present.push(first);
        }
    }
    if !apply {
        return Ok(present.iter().all(Option::is_some));
    }
    for (spec, rule) in specifications.iter().zip(present) {
        let current_address = rule
            .and_then(|rule| rule.dst.as_deref())
            .and_then(|dst| dst.parse().ok());
        let replace = enabled
            && matches!(spec.priority, ENDPOINT_RULE | BROKER_RULE)
            && current_address != spec.destination.map(|(address, _)| address);
        if let Some(rule) = rule
            && (!enabled || replace)
        {
            spec.change(family, host_prefix, "del", Some(rule))?;
        }
        if enabled && (rule.is_none() || replace) {
            spec.change(family, host_prefix, "add", None)?;
        }
    }
    Ok(true)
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keeps_only_direct_routes_with_a_device() {
        let routes = parse_routes(
            "-6",
            r#"[
            {"dst":"fd21:1::/64","dev":"eth0"},
            {"dst":"fd21:2::/64","nexthops":[{"dev":"eth0"},{"dev":"eth1"}]},
            {"dst":"fd21:3::/64","dev":"eth0","gateway":"fd21:1::1"}
        ]"#,
        )
        .expect("routes");
        assert_eq!(routes.len(), 1);
        assert_eq!(routes[0].destination, "fd21:1::/64");
    }
}

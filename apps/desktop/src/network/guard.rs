//! Own the nftables transaction and its direct-local egress rules.

use std::io::Write;
use std::net::{IpAddr, SocketAddrV4};
use std::process::{Command, Stdio};

use proton_pack_contracts::SignedPeerPayload;
use proton_pack_core::{BoxError, TUNNEL_DNS};
use serde::Deserialize;

use crate::network::{DEVICE, MARK, run};

pub(super) const NFT_TABLE: &str = "proton_pack_desktop";

pub(super) fn install(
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

pub(super) fn owned_table() -> Result<Option<String>, BoxError> {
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
